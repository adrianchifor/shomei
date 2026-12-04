//! mTLS credentials for the gateway's TCP listener and the tunnels they open.

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use http_body_util::Empty;
use hyper::{Method, Request, Uri, body::Bytes, header::HOST, http::uri::Authority};
use hyper_util::rt::TokioIo;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

use crate::{ssh::endpoint_port, tls_client};

const MAX_BRIDGE_CONNECTIONS: usize = 4096;
const MAX_ACCEPT_FAILURES: u32 = 100;

#[derive(Deserialize, Serialize)]
struct CredentialMetadata {
    origin: Url,
    endpoint: String,
    expires_at: u64,
    #[serde(default)]
    direct: bool,
}

/// A short-lived mTLS client certificate and its private key, as
/// [`Client::tcp_credentials`](crate::Client::tcp_credentials) returns them.
pub struct Credentials {
    metadata: CredentialMetadata,
    certificate: String,
    key: Zeroizing<String>,
}

impl Credentials {
    /// Assembles credentials kept somewhere other than a directory.
    /// `endpoint` is the gateway's mTLS listener as `HOST:PORT`, and `direct`
    /// marks a certificate bound to one named route.
    pub fn from_parts(
        origin: Url,
        endpoint: String,
        expires_at: u64,
        direct: bool,
        certificate_pem: String,
        key_pem: Zeroizing<String>,
    ) -> Self {
        Self {
            metadata: CredentialMetadata {
                origin,
                endpoint,
                expires_at,
                direct,
            },
            certificate: certificate_pem,
            key: key_pem,
        }
    }

    /// The HTTPS origin of the gateway that issued the certificate.
    pub fn origin(&self) -> &Url {
        &self.metadata.origin
    }

    /// The gateway's mTLS listener, as `HOST:PORT`.
    pub fn endpoint(&self) -> &str {
        &self.metadata.endpoint
    }

    /// Unix time at which the certificate expires.
    pub fn expires_at(&self) -> u64 {
        self.metadata.expires_at
    }

    pub fn certificate_pem(&self) -> &str {
        &self.certificate
    }

    pub fn key_pem(&self) -> &str {
        &self.key
    }

    /// How long the certificate remains valid. Fails once it has expired.
    pub fn lifetime(&self) -> Result<Duration> {
        Ok(self.listener()?.2)
    }

    /// A tunnel that authenticates with this certificate. `roots` identify
    /// the gateway.
    pub fn tunnel(self, roots: RootCertStore) -> Result<Tunnel> {
        Tunnel::new(self, roots)
    }

    /// Reads a directory written by [`write`](Self::write).
    pub fn read(dir: &Path) -> Result<Self> {
        let key_file =
            fs::File::open(dir.join("client-key.pem")).context("open the forward proxy key")?;
        let metadata = key_file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.mode() & 0o077 == 0,
            "the forward proxy key must be a private file"
        );
        let mut key = Zeroizing::new(String::new());
        key_file.take(32 * 1024).read_to_string(&mut key)?;
        Ok(Self {
            metadata: serde_json::from_slice(&fs::read(dir.join("proxy.json"))?)?,
            certificate: fs::read_to_string(dir.join("client.pem"))?,
            key,
        })
    }

    /// Writes the certificate and key to a new private directory at `dir`.
    pub fn write(&self, dir: &Path) -> Result<()> {
        DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("create a new credential directory at {}", dir.display()))?;
        let result = (|| {
            for (file, contents) in [
                ("client-key.pem", self.key.as_bytes()),
                ("client.pem", self.certificate.as_bytes()),
                ("proxy.json", &serde_json::to_vec(&self.metadata)?),
            ] {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join(file))?
                    .write_all(contents)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(dir);
        }
        result
    }

    fn listener(&self) -> Result<(&str, u16, Duration)> {
        let host = self
            .metadata
            .origin
            .domain()
            .context("missing forward gateway hostname")?;
        let port = endpoint_port(&self.metadata.endpoint, host, None)?;
        let lifetime = self
            .metadata
            .expires_at
            .saturating_sub(shomei_core::unix_seconds()?);
        ensure!(
            (1..=if self.metadata.direct { 86_400 } else { 3600 }).contains(&lifetime),
            "the forward proxy certificate is expired or has an invalid lifetime"
        );
        Ok((host, port, Duration::from_secs(lifetime)))
    }
}

/// Parses a tunnel destination in `HOST:PORT` form.
pub fn destination(value: &str) -> Result<Authority> {
    let authority: Authority = value
        .parse()
        .context("expected a destination in HOST:PORT form")?;
    shomei_core::target(&authority, None)
        .context("expected a valid destination in HOST:PORT form")?;
    Ok(authority)
}

/// Checks that credentials can be written to `out`: it must not exist and
/// its parent must. Call it before asking for an approval.
pub fn check_output_dir(out: &Path) -> Result<()> {
    ensure!(
        !out.try_exists()?,
        "credential output directory already exists"
    );
    let parent = match out.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    ensure!(
        parent.is_dir(),
        "the parent directory of {} does not exist",
        out.display()
    );
    Ok(())
}

/// An authenticated route through the gateway's mTLS listener. Cloning is
/// cheap, and every clone stops working when the certificate expires.
#[derive(Clone)]
pub struct Tunnel {
    tls: TlsConnector,
    host: Arc<str>,
    port: u16,
    deadline: Instant,
    direct: bool,
}

/// A byte stream to a tunnel destination.
pub trait TunnelStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TunnelStream for T {}

impl Tunnel {
    fn new(credentials: Credentials, roots: RootCertStore) -> Result<Self> {
        let (host, port, lifetime) = credentials.listener()?;
        let certificate = CertificateDer::from_pem_slice(credentials.certificate.as_bytes())?;
        let key = PrivateKeyDer::from_pem_slice(credentials.key.as_bytes())?;
        let tls = tls_client(roots)?.with_client_auth_cert(vec![certificate], key)?;
        Ok(Self {
            tls: TlsConnector::from(Arc::new(tls)),
            host: host.into(),
            port,
            deadline: Instant::now() + lifetime,
            direct: credentials.metadata.direct,
        })
    }

    /// When the certificate expires and the tunnel stops opening streams.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Opens a stream to `target`. A certificate bound to a named route
    /// reaches that route whatever `target` says.
    pub async fn open(&self, target: Authority) -> Result<Box<dyn TunnelStream>> {
        ensure!(
            Instant::now() < self.deadline,
            "the forward proxy certificate has expired"
        );
        timeout(Duration::from_secs(12), async {
            let socket = TcpStream::connect((self.host.as_ref(), self.port))
                .await
                .context("connect to the forward proxy")?;
            socket.set_nodelay(true)?;
            let tls = self
                .tls
                .connect(ServerName::try_from(self.host.to_string())?, socket)
                .await
                .context("authenticate the forward proxy with mTLS")?;
            if self.direct {
                return Ok(Box::new(tls) as Box<dyn TunnelStream>);
            }
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(connection.with_upgrades());
            let response = sender
                .send_request(
                    Request::builder()
                        .method(Method::CONNECT)
                        .header(HOST, target.as_str())
                        .uri(Uri::builder().authority(target).build()?)
                        .body(Empty::<Bytes>::new())?,
                )
                .await
                .context("open forward proxy tunnel")?;
            ensure!(
                response.status().is_success(),
                "forward proxy returned {}",
                response.status()
            );
            Ok(Box::new(TokioIo::new(hyper::upgrade::on(response).await?))
                as Box<dyn TunnelStream>)
        })
        .await
        .context("forward proxy connection timed out")?
    }

    /// Accepts plain TCP connections on `listener` and relays each one to
    /// `target` until the listener fails. Connection errors go to `report`.
    /// Stop it by dropping the future, for example at [`deadline`](Self::deadline).
    ///
    /// Anything that can reach `listener` gets the tunnel's access, so bind it
    /// to a loopback address unless you mean to share it.
    pub async fn serve(
        &self,
        listener: TcpListener,
        target: Authority,
        report: impl Fn(anyhow::Error) + Clone + Send + 'static,
    ) -> io::Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_BRIDGE_CONNECTIONS));
        let mut failures = 0;
        loop {
            let permit = slots
                .clone()
                .acquire_owned()
                .await
                .expect("connection semaphore stays open");
            let mut socket = match listener.accept().await {
                Ok((socket, _)) => socket,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                // Out of file descriptors, or another transient failure. Stop
                // only when the listener keeps failing.
                Err(error)
                    if matches!(error.raw_os_error(), Some(23 | 24))
                        || failures < MAX_ACCEPT_FAILURES =>
                {
                    if !matches!(error.raw_os_error(), Some(23 | 24)) {
                        failures += 1;
                    }
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            failures = 0;
            let tunnel = self.clone();
            let target = target.clone();
            let report = report.clone();
            tokio::spawn(async move {
                let result = async {
                    let _ = socket.set_nodelay(true);
                    let mut stream = tunnel.open(target).await?;
                    copy_bidirectional(&mut socket, &mut stream).await?;
                    Ok::<_, anyhow::Error>(())
                }
                .await;
                if let Err(error) = result {
                    report(error);
                }
                drop(permit);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_output_checks_the_parent_before_approval() {
        let dir = tempfile::tempdir().unwrap();
        assert!(check_output_dir(&dir.path().join("creds")).is_ok());
        assert!(check_output_dir(Path::new("creds-that-do-not-exist")).is_ok());
        assert!(check_output_dir(dir.path()).is_err());
        let missing = check_output_dir(&dir.path().join("missing/creds")).unwrap_err();
        assert!(missing.to_string().contains("parent directory"));
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        assert!(check_output_dir(&file.join("creds")).is_err());
    }
}
