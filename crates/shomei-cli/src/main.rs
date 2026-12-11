//! The `shomei` command: a terminal front end for the `shomei-client` SDK.

use std::{
    ffi::OsString,
    fs,
    io::{self, BufRead, Write},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use shomei_client::{
    ACCOUNT, Authority, Client, Credentials, HttpAccess, KeyModel, Prompt, Tunnel, Url,
    check_output_dir, destination, encode_identity, https_origin,
    identity::{self, Enroll},
    ssh::{self, OpenSsh},
    trust_roots,
};
use tokio::{net::TcpListener, time::sleep_until};
use zeroize::Zeroizing;

// Release builds set SHOMEI_VERSION to the release tag.
const VERSION: &str = match option_env!("SHOMEI_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser)]
#[command(name = "shomei", version = VERSION, about = "Client for a Shomei YubiKey authentication proxy")]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a credential on a USB YubiKey and save its public identity.
    Init(InitArgs),
    /// Print the saved public identity as a compact allowlist token.
    GetId(IdentityFile),
    /// Delete the local public identity after confirmation.
    Clear(IdentityFile),
    /// Approve HTTP access and print an assertion or forward session.
    Sign(SignArgs),
    /// Export a reusable, short-lived mTLS credential for TCP forwarding.
    Mtls(MtlsArgs),
    /// Open a local TCP bridge through the forward proxy.
    Connect(ConnectArgs),
    /// Connect to an allowlisted SSH host after YubiKey approval.
    Ssh(SshArgs),
    #[command(hide = true)]
    SshStdio { socket: PathBuf },
}

#[derive(Args)]
struct IdentityFile {
    /// Local public identity file. Defaults to ~/.shomei/identity.json.
    #[arg(long)]
    identity_file: Option<PathBuf>,
}

impl IdentityFile {
    fn resolve(self) -> Result<PathBuf> {
        match self.identity_file {
            Some(path) => Ok(path),
            None => identity::default_path(),
        }
    }
}

#[derive(Args)]
struct InitArgs {
    /// The gateway HTTPS origin, including its port if nonstandard.
    #[arg(long, env = "SHOMEI_PROXY", default_value = "https://localhost:8443", value_parser = https_origin)]
    proxy: Url,
    /// Set a FIDO2 PIN on a YubiKey that has never had one.
    #[arg(long)]
    set_pin: bool,
    /// Create an attested YubiKey 4 credential for a localhost demo.
    #[arg(long, conflicts_with = "set_pin")]
    u2f: bool,
    #[command(flatten)]
    identity: IdentityFile,
}

#[derive(Args)]
struct Access {
    /// The gateway HTTPS origin. Defaults to the origin in the local identity.
    #[arg(long, env = "SHOMEI_PROXY", value_parser = https_origin)]
    proxy: Option<Url>,
    /// PEM trust roots. Localhost can use ~/.shomei/localhost-ca.pem.
    #[arg(long, env = "SHOMEI_CA_FILE")]
    ca_file: Option<PathBuf>,
    #[command(flatten)]
    identity: IdentityFile,
}

impl Access {
    fn client(self) -> Result<Client> {
        let identity_file = self.identity.identity_file.as_deref();
        let origin = identity::resolve_origin(self.proxy, identity_file)?;
        client(origin, self.ca_file.as_deref(), identity_file)
    }
}

#[derive(Args)]
struct SignArgs {
    /// HTTP or HTTPS destination. Defaults to the gateway's own upstream.
    destination: Option<Url>,
    /// Authorize HTTP forwarding within this configured scope.
    #[arg(long, requires = "destination")]
    scope: Option<String>,
    /// Exchange the assertion for a reusable HTTP forward session.
    #[arg(long, requires = "destination")]
    session: bool,
    /// Bind the assertion to one reverse request with this method and the
    /// destination's exact path and query.
    #[arg(short = 'X', long, requires = "destination", conflicts_with_all = ["scope", "session"])]
    method: Option<String>,
    /// Approve with this machine's enrolled YubiKey on another device: print
    /// a link to open where the key is.
    #[arg(long, conflicts_with_all = ["scope", "session"])]
    remote: bool,
    #[command(flatten)]
    access: Access,
}

#[derive(Args)]
struct MtlsArgs {
    /// Forward proxy scope. The gateway selects it automatically when there is only one.
    #[arg(long)]
    scope: Option<String>,
    /// New directory for the certificate and private key.
    #[arg(long)]
    out: PathBuf,
    #[command(flatten)]
    access: Access,
}

#[derive(Args)]
struct ConnectArgs {
    /// Local loopback address for plain TCP clients. Use port 0 to pick a free port.
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,
    /// Destination through the forward proxy, in HOST:PORT form.
    #[arg(value_parser = destination)]
    target: Authority,
    #[command(flatten)]
    forward: CredentialsArgs,
    #[command(flatten)]
    access: Access,
}

#[derive(Args, Default)]
struct CredentialsArgs {
    /// Approve a new certificate for this scope. Optional when the gateway has one scope.
    #[arg(long, conflicts_with = "credentials")]
    scope: Option<String>,
    /// Reuse a certificate directory created by shomei mtls.
    #[arg(long)]
    credentials: Option<PathBuf>,
}

impl CredentialsArgs {
    fn enabled(&self) -> bool {
        self.scope.is_some() || self.credentials.is_some()
    }

    async fn tunnel(self, access: Access, target: &Authority) -> Result<Tunnel> {
        let Some(dir) = self.credentials else {
            return access.client()?.tunnel(self.scope.as_deref(), target).await;
        };
        let credentials = Credentials::read(&dir)
            .with_context(|| format!("read credentials from {}", dir.display()))?;
        let origin = https_origin(credentials.origin().as_str())?;
        ensure!(
            access.proxy.is_none_or(|proxy| proxy == origin),
            "the credentials are for a different gateway"
        );
        let origin =
            identity::resolve_origin(Some(origin), access.identity.identity_file.as_deref())?;
        credentials.tunnel(trust_roots(&origin, access.ca_file.as_deref())?)
    }
}

#[derive(Args)]
struct SshArgs {
    /// The gateway HTTPS origin or a tls://host:port TCP endpoint.
    #[arg(long, env = "SHOMEI_PROXY")]
    proxy: Option<Url>,
    /// The HTTPS authorization origin for tls:// proxies. Defaults to port 8443.
    #[arg(long, value_parser = https_origin)]
    auth_url: Option<Url>,
    /// Approve SSH over Tailscale and connect directly from this device.
    #[arg(long, conflicts_with_all = ["auth_url", "scope", "credentials"])]
    tailscale: bool,
    /// With --tailscale, take the approval from a YubiKey on another device.
    #[arg(long, requires = "tailscale")]
    remote: bool,
    /// PEM trust roots. Localhost can use ~/.shomei/localhost-ca.pem.
    #[arg(long, env = "SHOMEI_CA_FILE")]
    ca_file: Option<PathBuf>,
    #[command(flatten)]
    forward: CredentialsArgs,
    /// Pass one option or value to OpenSSH. Repeat with --ssh-arg=<value>.
    #[arg(long, allow_hyphen_values = true)]
    ssh_arg: Vec<OsString>,
    /// SSH username and an allowed destination host or reverse relay alias.
    #[arg(value_name = "USER@HOST")]
    destination: String,
    /// Optional remote command and arguments after --.
    #[arg(last = true, num_args = 1.., allow_hyphen_values = true)]
    command: Vec<OsString>,
}

#[derive(Debug)]
struct Terminal;

impl Prompt for Terminal {
    fn approving(&self, origin: &str, purpose: &str) {
        eprintln!("Authenticating {ACCOUNT} at {origin}.\nApproving {purpose}.");
    }

    fn pin(&self) -> Option<Zeroizing<String>> {
        match rpassword::prompt_password("YubiKey FIDO2 PIN: ") {
            Ok(pin) if !pin.is_empty() => Some(pin.into()),
            Ok(_) => None,
            Err(error) => {
                eprintln!("Cannot read a PIN from the terminal: {error}");
                None
            }
        }
    }

    fn new_pin(&self) -> Result<Zeroizing<String>> {
        let pin = Zeroizing::new(rpassword::prompt_password("New YubiKey FIDO2 PIN: ")?);
        let confirmation =
            Zeroizing::new(rpassword::prompt_password("Confirm the new FIDO2 PIN: ")?);
        ensure!(pin == confirmation, "FIDO2 PIN confirmation differs");
        Ok(pin)
    }

    fn touch(&self, model: KeyModel) {
        match model {
            KeyModel::YubiKey5 => eprintln!("Touch your YubiKey."),
            KeyModel::YubiKey4 => eprintln!("Touch your YubiKey 4."),
        }
    }
}

fn prompt() -> Arc<dyn Prompt> {
    Arc::new(Terminal)
}

fn client(origin: Url, ca_file: Option<&Path>, identity_file: Option<&Path>) -> Result<Client> {
    let roots = trust_roots(&origin, ca_file)?;
    let client = Client::new(origin, roots, prompt())?;
    Ok(with_local_identity(client, identity_file))
}

/// Tells the client which key this machine enrolled, when it enrolled one for
/// this gateway, so that the gateway lists that person's keys and no others.
/// The key is the one in `identity_file`, or in the default identity.
fn with_local_identity(client: Client, identity_file: Option<&Path>) -> Client {
    let own = identity_file
        .map(Path::to_owned)
        .or_else(|| identity::default_path().ok())
        .filter(|path| path.exists())
        .and_then(|path| identity::load(&path).ok())
        .filter(|identity| identity.origin == *client.origin());
    match own {
        Some(identity) => client.with_identity(&identity),
        None => client,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Arguments::parse().command {
        Command::Init(args) => init(args).await,
        Command::GetId(args) => {
            println!("{}", encode_identity(&identity::load(&args.resolve()?)?)?);
            Ok(())
        }
        Command::Clear(args) => {
            clear_identity(&args.resolve()?, io::stdin().lock(), io::stderr().lock())
        }
        Command::Sign(args) => sign(args).await,
        Command::Mtls(args) => export(args).await,
        Command::Connect(args) => connect(args).await,
        Command::Ssh(args) => run_ssh(args).await,
        Command::SshStdio { socket } => ssh::stdio(&socket),
    }
}

async fn init(args: InitArgs) -> Result<()> {
    let path = args.identity.resolve()?;
    ensure!(
        !path.try_exists()?,
        "identity already exists at {}. Run shomei get-id or choose another --identity-file",
        path.display()
    );
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(dir).context("create the local identity directory")?;
    }
    eprintln!(
        "Creating a YubiKey identity for {ACCOUNT} at {}.",
        args.proxy.origin().ascii_serialization()
    );
    let options = Enroll {
        set_pin: args.set_pin,
        u2f: args.u2f,
    };
    let enrolled = identity::enroll(&args.proxy, options, &prompt()).await?;
    identity::save(&path, &enrolled)?;
    if enrolled.needs_older_yubikey_5() {
        eprintln!(
            "This YubiKey 5 has firmware older than 5.7.4. A gateway accepts it only \
             with allow_older_yubikey_5 = true."
        );
    }
    eprintln!(
        "Saved public identity to {}. Run shomei get-id to export it.",
        path.display()
    );
    Ok(())
}

fn clear_identity(path: &Path, mut input: impl BufRead, mut output: impl Write) -> Result<()> {
    let original = fs::symlink_metadata(path)
        .with_context(|| format!("locate identity at {}", path.display()))?;
    ensure!(
        original.is_file() || original.is_symlink(),
        "identity path must point to a file"
    );
    write!(
        output,
        "Delete the local identity at {}? [y/N] ",
        path.display()
    )?;
    output.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer).context("read confirmation")?;
    let answer = answer.trim();
    if !answer.eq_ignore_ascii_case("y") && !answer.eq_ignore_ascii_case("yes") {
        writeln!(output, "Kept the local identity.")?;
        return Ok(());
    }
    let current = fs::symlink_metadata(path)
        .with_context(|| format!("locate identity at {}", path.display()))?;
    ensure!(
        (original.dev(), original.ino()) == (current.dev(), current.ino()),
        "the identity changed during confirmation. Run shomei clear again"
    );
    fs::remove_file(path).with_context(|| format!("remove identity at {}", path.display()))?;
    writeln!(output, "Deleted the local identity.")?;
    Ok(())
}

fn show_link(approval: &shomei_client::RemoteApproval) {
    eprintln!(
        "Open this link where your YubiKey is, within {} minutes:\n\n  {}\n\n\
         Approve only if the page shows the code {}.",
        approval.expires_in / 60,
        approval.url,
        approval.check
    );
}

async fn sign(args: SignArgs) -> Result<()> {
    let identity_file = args.access.identity.identity_file.clone();
    let client = args.access.client()?;
    let scope = args.scope.as_deref();
    let access = match (&args.destination, &args.method) {
        (None, _) => HttpAccess::Gateway,
        (Some(url), Some(method)) => HttpAccess::Request { method, url },
        (Some(url), None) => HttpAccess::Destination { url, scope },
    };
    if args.remote {
        let path = match identity_file {
            Some(path) => path,
            None => identity::default_path()?,
        };
        let approval = client
            .remote_approval(access, &identity::load(&path)?)
            .await?;
        show_link(&approval);
        println!("{}", client.remote_assertion(&approval).await?);
        return Ok(());
    }
    if args.session {
        let url = args.destination.as_ref().context("missing destination")?;
        println!("{}", client.forward_session(url, scope).await?);
        return Ok(());
    }
    println!("{}", client.sign_http(access).await?.token()?);
    Ok(())
}

async fn export(args: MtlsArgs) -> Result<()> {
    check_output_dir(&args.out)?;
    let client = args.access.client()?;
    let credentials = client.tcp_credentials(args.scope.as_deref(), None).await?;
    let lifetime = credentials.lifetime()?;
    credentials.write(&args.out)?;
    eprintln!(
        "Saved forward proxy credentials to {} for https://{} (expires in {}s).",
        args.out.display(),
        credentials.endpoint(),
        lifetime.as_secs()
    );
    Ok(())
}

async fn connect(args: ConnectArgs) -> Result<()> {
    ensure!(
        args.listen.ip().is_loopback(),
        "the TCP bridge must listen on a loopback address"
    );
    let listener = TcpListener::bind(args.listen)
        .await
        .context("bind the local TCP bridge")?;
    let tunnel = args.forward.tunnel(args.access, &args.target).await?;
    println!("{}", listener.local_addr()?);
    io::stdout().flush()?;
    tokio::select! {
        result = tunnel.serve(listener, args.target, |error| eprintln!("{error:#}")) => result?,
        _ = sleep_until(tunnel.deadline()) => {},
        result = tokio::signal::ctrl_c() => result?,
    }
    Ok(())
}

async fn run_ssh(mut args: SshArgs) -> Result<()> {
    let openssh = OpenSsh {
        destination: std::mem::take(&mut args.destination),
        args: std::mem::take(&mut args.ssh_arg),
        command: std::mem::take(&mut args.command),
    };
    let host = openssh.host()?;
    let helper = || std::env::current_exe().context("locate the shomei executable");
    let https = |proxy: &Option<Url>| {
        proxy
            .as_ref()
            .map(|proxy| https_origin(proxy.as_str()))
            .transpose()
    };
    let status = if args.tailscale {
        ensure!(
            shomei_client::is_tailscale_target(host),
            "expected a MagicDNS hostname or Tailscale IP"
        );
        let origin = identity::resolve_origin(https(&args.proxy)?, None)?;
        let client = client(origin, args.ca_file.as_deref(), None)?;
        if args.remote {
            let identity = identity::load(&identity::default_path()?)?;
            let approval = client
                .remote_tailscale_approval(Some(host), &identity)
                .await?;
            show_link(&approval);
            let token = client.remote_assertion(&approval).await?;
            client.tailscale_ssh_with(&token).await?;
        } else {
            client.approve_tailscale_ssh(Some(host)).await?;
        }
        openssh.run_tailscale().await?
    } else if args
        .proxy
        .as_ref()
        .is_none_or(|proxy| proxy.scheme() != "tls")
    {
        ensure!(
            args.auth_url.is_none(),
            "--auth-url is only used with tls:// proxies"
        );
        let access = Access {
            proxy: https(&args.proxy)?,
            ca_file: args.ca_file,
            identity: IdentityFile {
                identity_file: None,
            },
        };
        let address = ssh::tunnel_target(host)?;
        let tunnel = args.forward.tunnel(access, &address).await?;
        openssh
            .run_over(tunnel.open(address).await?, &helper()?)
            .await?
    } else {
        ensure!(
            !args.forward.enabled(),
            "--scope and --credentials require an HTTPS proxy URL"
        );
        let proxy = args.proxy.as_ref().context("missing TLS proxy URL")?;
        let (origin, expected_port) = ssh::proxy_origins(proxy, args.auth_url)?;
        let stream = client(origin, args.ca_file.as_deref(), None)?
            .ssh_relay(host, expected_port)
            .await?;
        openssh.run_over(stream, &helper()?).await?
    };
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arguments_are_consistent() {
        use clap::CommandFactory;
        Arguments::command().debug_assert();
    }

    #[test]
    fn clearing_the_identity_requires_an_explicit_yes() {
        let directory = tempfile::tempdir().unwrap();
        let identity = directory.path().join("identity.json");
        let ca = directory.path().join("localhost-ca.pem");
        fs::write(&identity, "identity").unwrap();
        fs::write(&ca, "ca").unwrap();

        for answer in ["", "\n", "no\n"] {
            let mut output = Vec::new();
            clear_identity(&identity, answer.as_bytes(), &mut output).unwrap();
            assert!(identity.exists());
            assert!(String::from_utf8(output).unwrap().contains("[y/N]"));
        }
        clear_identity(&identity, &b"yes\n"[..], io::sink()).unwrap();
        assert!(!identity.exists());
        assert!(ca.exists());
    }
}
