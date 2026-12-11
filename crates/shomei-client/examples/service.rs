//! How a service embeds the SDK. Each function is one task a service might
//! do; `main` only wires up the first one.
//!
//! ```sh
//! SHOMEI_PROXY=https://gateway.example.com:8443 cargo run --example service
//! ```

use std::{path::Path, sync::Arc};

use shomei_client::{
    Client, Credentials, HttpAccess, KeyModel, Prompt, Result, Url, Zeroizing, destination,
    encode_identity, https_origin,
    identity::{self, Enroll},
    ssh::{self, OpenSsh},
    trust_roots,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Reaches the person holding the YubiKey. A real service would notify its
/// operator and read the PIN from its own secret store or interface.
#[derive(Debug)]
struct Operator;

impl Prompt for Operator {
    fn approving(&self, origin: &str, purpose: &str) {
        eprintln!("{origin} asks to approve {purpose}");
    }

    fn pin(&self) -> Option<Zeroizing<String>> {
        // Each failed call with a wrong PIN spends one of the key's attempts.
        std::env::var("YUBIKEY_PIN").ok().map(Zeroizing::new)
    }

    fn new_pin(&self) -> Result<Zeroizing<String>> {
        anyhow::bail!("this service does not set PINs")
    }

    fn touch(&self, model: KeyModel) {
        eprintln!("Touch the {model:?} now");
    }
}

/// One client per gateway. It is cheap to clone and safe to share.
fn client(origin: Url, ca_file: Option<&Path>) -> Result<Client> {
    let roots = trust_roots(&origin, ca_file)?;
    Client::new(origin, roots, Arc::new(Operator))
}

/// Run once per YubiKey. Returns the allowlist token for the gateway's
/// `identities` file. The identity file holds no secret.
async fn enroll(origin: &Url, identity_file: &Path) -> Result<String> {
    let prompt: Arc<dyn Prompt> = Arc::new(Operator);
    let enrolled = identity::enroll(origin, Enroll::default(), &prompt).await?;
    identity::save(identity_file, &enrolled)?;
    encode_identity(&enrolled)
}

/// Headers for requests through the gateway. Every call asks for one touch.
async fn http_headers(client: &Client) -> Result<Vec<(&'static str, String)>> {
    // Any path on the gateway's own upstream. The response sets a session
    // cookie that later requests can reuse.
    let site = client.sign_http(HttpAccess::Gateway).await?.token()?;

    // One request only: this method, path, and query. No session is issued.
    let deploy: Url = "https://deploy.example.com/api/deploy?env=prod".parse()?;
    let request = HttpAccess::Request {
        method: "POST",
        url: &deploy,
    };
    let once = client.sign_http(request).await?.token()?;

    // A forward-proxy session, reusable until the gateway's session TTL.
    let internal: Url = "http://reports.internal.example.com/today".parse()?;
    let session = client.forward_session(&internal, None).await?;

    Ok(vec![
        ("Authorization", format!("Shomei {site}")),
        ("Authorization", format!("Shomei {once}")),
        ("Proxy-Authorization", format!("Shomei-Session {session}")),
    ])
}

/// A TCP stream to a forward destination or a named TCP route.
async fn tcp(client: &Client) -> Result<Vec<u8>> {
    let target = destination("db.internal.example.com:5432")?;
    // One touch. The tunnel then opens streams until its certificate expires.
    let tunnel = client.tunnel(None, &target).await?;
    let mut stream = tunnel.open(target).await?;
    stream.write_all(b"hello").await?;
    let mut reply = vec![0; 5];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

/// Approve a scope certificate once and reuse it from another process.
async fn export_and_reuse(client: &Client, dir: &Path) -> Result<()> {
    shomei_client::check_output_dir(dir)?;
    let credentials = client.tcp_credentials(None, None).await?;
    credentials.write(dir)?;

    // Later, with no YubiKey: the directory is the credential.
    let tunnel = Credentials::read(dir)?.tunnel(client.roots().clone())?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:15432").await?;
    let target = destination("db.internal.example.com:5432")?;
    tokio::select! {
        result = tunnel.serve(listener, target, |error| eprintln!("{error:#}")) => result?,
        _ = tokio::time::sleep_until(tunnel.deadline()) => {}
    }
    Ok(())
}

/// Run a remote command over SSH through a forward tunnel.
async fn remote_command(client: &Client) -> Result<bool> {
    let openssh = OpenSsh {
        destination: "ubuntu@host.internal.example.com".into(),
        args: vec!["-o".into(), "StrictHostKeyChecking=yes".into()],
        command: vec!["id".into(), "-un".into()],
    };
    let target = ssh::tunnel_target(openssh.host()?)?;
    let stream = client.tunnel(None, &target).await?.open(target).await?;
    // OpenSSH calls this executable back as `<exe> ssh-stdio <socket>`.
    let helper = std::env::current_exe()?;
    Ok(openssh.run_over(stream, &helper).await?.success())
}

// Hardware calls block, so the SDK needs the multi-threaded runtime.
#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<()> {
    // Serve OpenSSH's callback before anything else.
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|arg| arg == "ssh-stdio") {
        let socket = args.next().expect("socket path");
        return ssh::stdio(Path::new(&socket));
    }

    let origin = https_origin(&std::env::var("SHOMEI_PROXY")?)?;
    let client = client(origin, None)?;
    for (name, value) in http_headers(&client).await? {
        println!("{name}: {value}");
    }

    // The other tasks, kept compiling.
    let _ = (enroll, tcp, export_and_reuse, remote_command);
    Ok(())
}
