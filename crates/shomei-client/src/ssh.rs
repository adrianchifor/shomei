//! Running OpenSSH through a gateway stream, or directly over Tailscale
//! after an approval.

use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Shutdown},
    os::{
        fd::AsFd,
        unix::{fs::PermissionsExt, net::UnixStream as BlockingStream},
    },
    path::Path,
    process::ExitStatus,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use hyper::http::uri::Authority;
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::UnixListener,
    process::Command,
    time::timeout,
};
use url::Url;

use crate::https_origin;

/// An OpenSSH invocation.
#[derive(Clone, Debug, Default)]
pub struct OpenSsh {
    /// `USER@HOST`, where the host is an allowed destination or relay alias.
    pub destination: String,
    /// Extra OpenSSH options. Options the SDK sets take precedence.
    pub args: Vec<OsString>,
    /// Remote command and arguments. Empty for an interactive shell.
    pub command: Vec<OsString>,
}

impl OpenSsh {
    /// The host part of [`destination`](Self::destination), validated.
    pub fn host(&self) -> Result<&str> {
        host(&self.destination)
    }

    /// Runs OpenSSH directly to the destination over Tailscale. Call
    /// [`Client::approve_tailscale_ssh`](crate::Client::approve_tailscale_ssh)
    /// first.
    pub async fn run_tailscale(&self) -> Result<ExitStatus> {
        self.tailscale_command()?
            .status()
            .await
            .context("run OpenSSH over Tailscale")
    }

    fn tailscale_command(&self) -> Result<Command> {
        let host = self.host()?;
        let mut ssh = openssh_command();
        ssh.arg("-o")
            .arg(format!("HostName={host}"))
            .args([
                "-p",
                "22",
                "-o",
                "ProxyCommand=none",
                "-o",
                "PreferredAuthentications=none",
                "-o",
                "IdentityAgent=none",
                "-o",
                "ForwardAgent=no",
            ])
            .args(&self.args)
            .args(["-o", "ConnectionAttempts=5", "-o", "ConnectTimeout=5"])
            .arg("--")
            .arg(&self.destination)
            .args(&self.command);
        Ok(ssh)
    }

    /// Runs OpenSSH with `stream` as its transport, for example a
    /// [`Tunnel`](crate::Tunnel) stream or the gateway's SSH relay.
    ///
    /// OpenSSH reaches the stream through a `ProxyCommand` that runs
    /// `<helper> ssh-stdio <socket>`. `helper` is an executable that calls
    /// [`stdio`] with that socket path, usually the current one.
    pub async fn run_over(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        helper: &Path,
    ) -> Result<ExitStatus> {
        let host = self.host()?;
        let dir = bridge_dir()?;
        let socket_path = dir.path().join("ssh.sock");
        let listener = UnixListener::bind(&socket_path).context("open local SSH bridge")?;
        let executable = shell_arg(helper.as_os_str())?;
        let socket = shell_arg(socket_path.as_os_str())?;
        let mut ssh = openssh_command();
        ssh.arg("-o")
            .arg(format!("ProxyCommand={executable} ssh-stdio {socket}"))
            .arg("-o")
            .arg(format!("HostKeyAlias={host}"))
            .arg("-o")
            .arg("ProxyUseFdpass=no")
            .args(&self.args)
            .arg("--")
            .arg(&self.destination)
            .args(&self.command);
        let mut ssh = ssh.spawn().context("start OpenSSH")?;
        let bridge = async {
            let (mut socket, _) = listener.accept().await.context("accept local SSH bridge")?;
            copy_bidirectional(&mut socket, &mut stream)
                .await
                .context("relay SSH traffic")?;
            Ok::<_, anyhow::Error>(())
        };
        let status = tokio::select! {
            biased;
            status = ssh.wait() => status,
            result = bridge => {
                if result.is_err()
                    && let Ok(Ok(status)) = timeout(Duration::from_secs(1), ssh.wait()).await
                {
                    return Ok(status);
                }
                result?;
                ssh.wait().await
            }
        };
        status.context("wait for OpenSSH")
    }
}

/// The address `shomei connect` and `shomei ssh` tunnel to for an SSH host.
pub fn tunnel_target(host: &str) -> Result<Authority> {
    crate::destination(&if host.contains(':') {
        format!("[{host}]:22")
    } else {
        format!("{host}:22")
    })
}

/// The host of a `USER@HOST` destination. Rejects anything OpenSSH could
/// read as an option.
pub fn host(destination: &str) -> Result<&str> {
    let (user, host) = destination
        .split_once('@')
        .context("expected SSH destination USER@HOST")?;
    let valid = |value: &str| {
        !value.is_empty()
            && value.len() <= 253
            && !value.starts_with('-')
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    };
    ensure!(valid(user), "invalid SSH username");
    if let Some(ip) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        && ip.parse::<std::net::Ipv6Addr>().is_ok()
    {
        return Ok(ip);
    }
    ensure!(
        valid(host) || host.parse::<IpAddr>().is_ok(),
        "invalid SSH host alias"
    );
    Ok(host)
}

/// The HTTPS approval origin and, for a `tls://host:port` proxy, the TCP
/// port the caller named. `auth_url` overrides the default approval origin
/// `https://host:8443` of a `tls://` proxy.
pub fn proxy_origins(proxy: &Url, auth_url: Option<Url>) -> Result<(Url, Option<u16>)> {
    if proxy.scheme() == "https" {
        ensure!(
            auth_url.is_none(),
            "--auth-url is only used with tls:// proxies"
        );
        return Ok((https_origin(proxy.as_str())?, None));
    }
    ensure!(
        proxy.scheme() == "tls"
            && proxy.domain().is_some()
            && proxy.port().is_some_and(|port| port != 0)
            && proxy.username().is_empty()
            && proxy.password().is_none()
            && matches!(proxy.path(), "" | "/")
            && proxy.query().is_none()
            && proxy.fragment().is_none(),
        "expected an HTTPS origin or tls://host:port"
    );
    let host = proxy.domain().context("missing TCP gateway hostname")?;
    let origin = match auth_url {
        Some(origin) => origin,
        None => https_origin(&format!("https://{host}:8443"))?,
    };
    ensure!(
        origin
            .domain()
            .is_some_and(|domain| domain.eq_ignore_ascii_case(host)),
        "the HTTPS and TCP gateway hostnames must match"
    );
    Ok((origin, proxy.port()))
}

pub(crate) fn endpoint_port(endpoint: &str, host: &str, expected_port: Option<u16>) -> Result<u16> {
    let authority: Authority = endpoint
        .parse()
        .context("invalid TCP endpoint from the gateway")?;
    ensure!(
        !endpoint.contains('@') && authority.host().eq_ignore_ascii_case(host),
        "the TCP endpoint must use the gateway hostname"
    );
    let port = authority
        .port_u16()
        .filter(|port| *port != 0)
        .context("the TCP endpoint is missing a valid port")?;
    ensure!(
        expected_port.is_none_or(|expected| expected == port),
        "the gateway issued access for a different TCP endpoint"
    );
    Ok(port)
}

// Keep the bridge socket private regardless of umask. The path stays short for sun_path.
fn bridge_dir() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix("shomei-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
}

fn openssh_command() -> Command {
    let mut ssh = Command::new("ssh");
    ssh.kill_on_drop(true)
        .args(["-o", "ControlMaster=no", "-o", "ControlPath=none"]);
    ssh
}

fn shell_arg(value: &OsStr) -> Result<String> {
    let value = value
        .to_str()
        .context("the SSH bridge path must be UTF-8")?;
    Ok(format!(
        "'{}'",
        value.replace('%', "%%").replace('\'', "'\"'\"'")
    ))
}

/// Relays stdin and stdout to the bridge socket of [`OpenSsh::run_over`].
/// The helper executable calls this for its `ssh-stdio <socket>` command.
pub fn stdio(socket: &Path) -> Result<()> {
    let mut stream = BlockingStream::connect(socket).context("connect local SSH bridge")?;
    let mut output = stream.try_clone()?;
    std::thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut output);
        let _ = output.shutdown(Shutdown::Write);
    });
    // Write each chunk to fd 1 directly; the stdout LineWriter would split chunks at newlines.
    let mut stdout = fs::File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let mut buffer = [0; 16 * 1024];
    loop {
        let bytes = stream.read(&mut buffer)?;
        if bytes == 0 {
            return Ok(());
        }
        stdout.write_all(&buffer[..bytes])?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_bridge_directory_is_private() {
        let dir = bridge_dir().unwrap();
        let mode = fs::metadata(dir.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn tailscale_connects_directly_without_ssh_credentials() {
        let ssh = OpenSsh {
            destination: "ubuntu@deploy.example.ts.net".into(),
            args: vec!["-v".into()],
            command: vec!["id".into()],
        };
        let command = ssh.tailscale_command().unwrap();
        let options = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect::<Vec<_>>();
        let custom = options.iter().position(|arg| *arg == "-v").unwrap();
        for pair in [
            ["-p", "22"],
            ["-o", "HostName=deploy.example.ts.net"],
            ["-o", "ProxyCommand=none"],
            ["-o", "PreferredAuthentications=none"],
            ["-o", "IdentityAgent=none"],
            ["-o", "ForwardAgent=no"],
        ] {
            assert!(options[..custom].windows(2).any(|args| args == pair));
        }
        assert!(options.ends_with(&["--", ssh.destination.as_str(), "id"]));
    }

    #[test]
    fn verifies_ssh_destination_and_gateway_endpoint() {
        assert_eq!(host("ubuntu@deploy.example").unwrap(), "deploy.example");
        assert_eq!(host("ubuntu@[::1]").unwrap(), "::1");
        assert!(host("user@different:2222").is_err());
        assert!(host("-oProxyCommand=echo@deploy").is_err());
        let (origin, port) =
            proxy_origins(&Url::parse("tls://gateway.example:9443").unwrap(), None).unwrap();
        assert_eq!(origin.as_str(), "https://gateway.example:8443/");
        assert_eq!(
            endpoint_port("gateway.example:9443", "gateway.example", port).unwrap(),
            9443
        );
        assert!(endpoint_port("gateway.example:22", "gateway.example", port).is_err());
        assert!(endpoint_port("unexpected.example:9443", "gateway.example", port).is_err());
    }

    #[test]
    fn quotes_proxy_command_paths_with_spaces_and_percent_tokens() {
        assert_eq!(
            shell_arg(OsStr::new("/tmp/my %h/key's")).unwrap(),
            "'/tmp/my %%h/key'\"'\"'s'"
        );
    }
}
