//! Client SDK for a [Shomei](https://github.com/adrianchifor/shomei) gateway.
//!
//! Everything the `shomei` CLI does goes through this crate: enrolling a
//! YubiKey, approving HTTP access, obtaining mTLS certificates, and opening
//! TCP and SSH tunnels. A service links it to do the same without spawning
//! the CLI.
//!
//! A [`Client`] talks to one gateway. Each approval asks the YubiKey on this
//! machine for a signature, and reaches the person holding it through the
//! [`Prompt`] you supply.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use shomei_client::{Client, HttpAccess, Prompt};
//! # async fn example(prompt: Arc<dyn Prompt>) -> anyhow::Result<()> {
//! let origin = shomei_client::https_origin("https://gateway.example.com:8443")?;
//! let roots = shomei_client::trust_roots(&origin, None)?;
//! let client = Client::new(origin, roots, prompt)?;
//!
//! // Send as `Authorization: Shomei <assertion>`.
//! let assertion = client.sign_http(HttpAccess::Gateway).await?;
//!
//! // A TCP stream to a forward destination, over a fresh mTLS certificate.
//! let target = shomei_client::destination("db.internal.example.com:5432")?;
//! let tunnel = client.tunnel(None, &target).await?;
//! let stream = tunnel.open(target).await?;
//! # Ok(()) }
//! ```
//!
//! Hardware calls block, so the SDK needs Tokio's multi-threaded runtime.

mod forward;
mod hardware;
pub mod identity;
pub mod ssh;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Uri, body::Bytes, header::CONTENT_TYPE};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client as HttpClient, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ML_DSA_65};
use rustls::{
    ClientConfig,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{net::TcpStream, task::block_in_place, time::timeout};
use tokio_rustls::{TlsConnector, client::TlsStream};
use uuid::Uuid;
use webauthn_rs::prelude::{PublicKeyCredential, RequestChallengeResponse};

pub use anyhow::{Error, Result};
pub use forward::{Credentials, Tunnel, TunnelStream, check_output_dir, destination};
pub use hardware::{KeyModel, Prompt};
pub use hyper::http::uri::Authority;
pub use rustls::RootCertStore;
pub use shomei_core::{ACCOUNT, StaticIdentity, encode_identity, is_tailscale_target};
pub use url::Url;
pub use zeroize::Zeroizing;

/// Parses a gateway HTTPS origin such as `https://gateway.example.com:8443`.
pub fn https_origin(value: &str) -> Result<Url> {
    let url = Url::parse(value).context("parse HTTPS origin")?;
    shomei_core::validate_origin(&url)?;
    ensure!(
        url.port() != Some(0),
        "the HTTPS gateway port must be nonzero"
    );
    Ok(url)
}

fn localhost_ca(origin: &Url, home: Option<&Path>) -> Result<Option<PathBuf>> {
    let Some(home) = home.filter(|_| origin.domain() == Some("localhost")) else {
        return Ok(None);
    };
    let path = home.join(".shomei/localhost-ca.pem");
    Ok(path.try_exists()?.then_some(path))
}

/// The roots to trust for the gateway at `origin`: the PEM file at `ca_file`
/// when given, else `~/.shomei/localhost-ca.pem` for a localhost gateway
/// that has one, else the public web roots.
pub fn trust_roots(origin: &Url, ca_file: Option<&Path>) -> Result<RootCertStore> {
    let local = if ca_file.is_none() {
        localhost_ca(origin, identity::home_directory().as_deref())?
    } else {
        None
    };
    let Some(path) = ca_file.or(local.as_deref()) else {
        return Ok(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        });
    };
    let mut store = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(path)
        .with_context(|| format!("open gateway CA file {}", path.display()))?
    {
        store
            .add(certificate?)
            .context("invalid gateway trust root")?;
    }
    ensure!(
        !store.is_empty(),
        "gateway CA file contains no certificates"
    );
    Ok(store)
}

/// A TLS 1.3 client configuration that prefers hybrid post-quantum key
/// exchange, as every connection to a gateway uses.
pub fn tls_client(
    roots: RootCertStore,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>> {
    Ok(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots),
    )
}

#[derive(Clone, Copy, Debug)]
pub enum HttpAccess<'a> {
    /// Any path on the gateway's own upstream.
    Gateway,
    /// Any path at a named reverse host, or the forward scope that `url`
    /// falls in. `scope` selects one when the gateway has several.
    Destination {
        url: &'a Url,
        scope: Option<&'a str>,
    },
    /// One reverse request: this method with the exact path and query of
    /// `url`. The gateway issues no session for it.
    Request { method: &'a str, url: &'a Url },
}

/// A one-use YubiKey approval, ready to send to the gateway.
#[derive(Serialize)]
pub struct Assertion {
    challenge_id: Uuid,
    credential: PublicKeyCredential,
}

impl Assertion {
    /// The value for an `Authorization: Shomei <token>` or
    /// `Proxy-Authorization: Shomei <token>` header.
    pub fn token(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?))
    }
}

/// The start of a remote approval request: the key that will approve, and
/// proof that this machine holds its public identity.
fn remote_request(identity: &StaticIdentity) -> Result<serde_json::Value> {
    Ok(serde_json::json!({
        "credential": identity.credential_id(),
        "identity": URL_SAFE_NO_PAD.encode(identity.identity_proof()?),
    }))
}

fn tailscale_request(host: Option<&str>) -> Result<serde_json::Value> {
    ensure!(
        host.is_none_or(is_tailscale_target),
        "expected a MagicDNS hostname or Tailscale IP"
    );
    Ok(match host {
        Some(host) => serde_json::json!({ "target": host }),
        None => serde_json::json!({}),
    })
}

/// An approval waiting to be given on another device.
#[derive(Deserialize)]
pub struct RemoteApproval {
    /// The page to open on the device that has the YubiKey.
    pub url: Url,
    /// A short code the page shows too, for the person to compare.
    pub check: String,
    /// Seconds until the link stops working.
    pub expires_in: u64,
    approval: String,
    secret: String,
}

/// The letters of a [`RemoteApproval::check`], as the gateway makes them.
const CHECK_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

impl RemoteApproval {
    /// Refuses a link that is not the gateway's own approval page for this
    /// request, or a code the gateway would not make, before either is shown.
    fn verify(&self, origin: &Url) -> Result<()> {
        let page = format!("/_shomei/approve/{}", self.approval);
        ensure!(
            self.url.origin() == origin.origin()
                && self.url.path() == page
                && self.url.query().is_none()
                && self.url.fragment().is_none(),
            "gateway returned an approval link to another page"
        );
        let group =
            |part: &str| part.len() == 4 && part.bytes().all(|byte| CHECK_ALPHABET.contains(&byte));
        ensure!(
            self.check
                .split_once('-')
                .is_some_and(|(first, second)| group(first) && group(second)),
            "gateway returned an invalid approval code"
        );
        Ok(())
    }
}

impl std::fmt::Debug for RemoteApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteApproval")
            .field("url", &self.url)
            .field("check", &self.check)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Started {
    challenge_id: Uuid,
    #[serde(flatten)]
    options: RequestChallengeResponse,
}

/// A connection to one gateway's approval API.
#[derive(Clone)]
pub struct Client {
    origin: Url,
    roots: RootCertStore,
    http: HttpClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
    prompt: Arc<dyn Prompt>,
    /// The key this client signs with, when it was named: its credential ID
    /// as the gateway reads it, and as a challenge lists it.
    own: Option<(Arc<str>, Arc<[u8]>)>,
}

impl Client {
    /// `origin` is the gateway's HTTPS origin, as [`https_origin`] returns
    /// it, and `roots` the certificate authorities trusted to identify it.
    pub fn new(origin: Url, roots: RootCertStore, prompt: Arc<dyn Prompt>) -> Result<Self> {
        shomei_core::validate_origin(&origin)?;
        let mut transport = HttpConnector::new();
        transport.enforce_http(false);
        transport.set_connect_timeout(Some(Duration::from_secs(5)));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_client(roots.clone())?.with_no_client_auth())
            .https_only()
            .enable_http1()
            .wrap_connector(transport);
        let http = HttpClient::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .http1_max_buf_size(32 * 1024)
            .build(connector);
        Ok(Self {
            origin,
            roots,
            http,
            prompt,
            own: None,
        })
    }

    /// Names the enrolled key this client signs with.
    ///
    /// A gateway lists every enrolled key in a challenge unless it is told
    /// who asks. With an identity the client tells it, and the challenge then
    /// lists that key and the others of the same user, however many keys the
    /// gateway holds: any of that person's keys can answer. Without one the
    /// whole list goes to the YubiKey, which takes only a few credentials in
    /// one request (eight on a YubiKey 5), so signing fails once the gateway
    /// holds more keys than that.
    pub fn with_identity(mut self, identity: &StaticIdentity) -> Self {
        self.own = Some((
            identity.credential_id().into(),
            identity.credential().into(),
        ));
        self
    }

    pub fn origin(&self) -> &Url {
        &self.origin
    }

    pub fn roots(&self) -> &RootCertStore {
        &self.roots
    }

    /// Approves HTTP access and returns the one-use assertion.
    pub async fn sign_http(&self, access: HttpAccess<'_>) -> Result<Assertion> {
        self.sign_http_for(access, false).await
    }

    /// Approves a reusable HTTP forward session and returns the value for
    /// `Proxy-Authorization: Shomei-Session <token>`. The session covers
    /// every destination in the forward scope that `url` falls in, or in
    /// `scope` when the caller names one.
    pub async fn forward_session(&self, url: &Url, scope: Option<&str>) -> Result<String> {
        #[derive(Deserialize)]
        struct ForwardSession {
            proxy_session: String,
        }
        let signed = self
            .sign_http_for(HttpAccess::Destination { url, scope }, true)
            .await?;
        let session: ForwardSession = self.post("finish", &signed).await?;
        Ok(session.proxy_session)
    }

    async fn sign_http_for(&self, access: HttpAccess<'_>, session: bool) -> Result<Assertion> {
        let (url, scope, method) = match access {
            HttpAccess::Gateway => {
                let purpose = "HTTP access to any path at this gateway";
                return self
                    .sign_challenge("start", &serde_json::json!({}), purpose)
                    .await;
            }
            HttpAccess::Destination { url, scope } => (url, scope, None),
            HttpAccess::Request { method, url } => (url, None, Some(method)),
        };
        let mut body = serde_json::json!({
            "http_destination": url,
            "forward_scope": scope,
        });
        let site = url.origin().ascii_serialization();
        let purpose = if let Some(method) = method {
            body["http_method"] = method.into();
            format!("only {method} {url}")
        } else if session {
            match scope {
                Some(name) => {
                    format!("a reusable HTTP forward session for every destination in scope {name}")
                }
                None => format!(
                    "a reusable HTTP forward session for every destination in the forward scope of {site}"
                ),
            }
        } else {
            format!("HTTP access to any path at {site}, or to its whole forward scope")
        };
        self.sign_challenge("start", &body, &purpose).await
    }

    /// Asks for `access` to be approved on another device, with the key that
    /// `identity` records. Show the person the link and the code, then wait
    /// with [`Client::remote_assertion`].
    pub async fn remote_approval(
        &self,
        access: HttpAccess<'_>,
        identity: &StaticIdentity,
    ) -> Result<RemoteApproval> {
        let mut body = remote_request(identity)?;
        match access {
            HttpAccess::Gateway => {}
            HttpAccess::Destination { url, scope } => {
                ensure!(scope.is_none(), "a remote approval has no forward scope");
                body["http_destination"] = url.as_str().into();
            }
            HttpAccess::Request { method, url } => {
                body["http_destination"] = url.as_str().into();
                body["http_method"] = method.into();
            }
        }
        self.open_remote(&body).await
    }

    async fn open_remote(&self, body: &serde_json::Value) -> Result<RemoteApproval> {
        let approval: RemoteApproval = self.post("remote/start", body).await?;
        approval.verify(&self.origin)?;
        Ok(approval)
    }

    /// Waits until `approval` is given and returns a token to send where an
    /// [`Assertion::token`] goes. Like one, it works once.
    pub async fn remote_assertion(&self, approval: &RemoteApproval) -> Result<String> {
        #[derive(Deserialize)]
        struct Status {
            approved: bool,
        }
        let request = serde_json::json!({
            "approval": approval.approval,
            "secret": approval.secret,
        });
        let wait = Duration::from_secs(approval.expires_in.min(3600));
        timeout(wait, async {
            loop {
                let status: Status = self.post("remote/status", &request).await?;
                if status.approved {
                    return Ok(format!("{}.{}", approval.approval, approval.secret));
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        })
        .await
        .context("the approval link expired before it was approved")?
    }

    /// Approves a short-lived mTLS certificate for the gateway's TCP
    /// listener. With a `target` the gateway may bind the certificate to that
    /// named route; otherwise it covers a forward scope, which `scope` selects
    /// when the gateway has several.
    pub async fn tcp_credentials(
        &self,
        scope: Option<&str>,
        target: Option<&Authority>,
    ) -> Result<Credentials> {
        #[derive(Deserialize)]
        struct Certificate {
            certificate_pem: String,
            expires_at: u64,
            forward_endpoint: Option<String>,
            tcp_endpoint: Option<String>,
        }
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
        let csr = CertificateParams::default()
            .serialize_request(&key)?
            .pem()?;
        let signed = if let Some(target) = target {
            self.sign_challenge(
                "start",
                &serde_json::json!({
                    "tcp_destination": target.as_str(),
                    "client_csr_pem": csr,
                    "forward_scope": scope,
                }),
                &format!("a TCP certificate for {target}, or for its whole forward scope"),
            )
            .await?
        } else {
            let (body, purpose) = match scope {
                Some(name) => (
                    serde_json::json!({ "forward_scope": name, "client_csr_pem": csr }),
                    format!("a TCP certificate for every destination in scope {name}"),
                ),
                None => (
                    serde_json::json!({ "forward": true, "client_csr_pem": csr }),
                    "a TCP certificate for every destination in the forward scope".to_owned(),
                ),
            };
            self.sign_challenge("start", &body, &purpose).await?
        };
        let grant: Certificate = self.post("finish", &signed).await?;
        let (endpoint, direct) = match (grant.forward_endpoint, grant.tcp_endpoint) {
            (Some(endpoint), None) => (endpoint, false),
            (None, Some(endpoint)) if target.is_some() => (endpoint, true),
            _ => bail!("gateway returned an invalid TCP approval"),
        };
        Ok(Credentials::from_parts(
            self.origin.clone(),
            endpoint,
            grant.expires_at,
            direct,
            grant.certificate_pem,
            key.serialize_pem().into(),
        ))
    }

    /// Approves a certificate for `target` and returns a tunnel that uses it.
    pub async fn tunnel(&self, scope: Option<&str>, target: &Authority) -> Result<Tunnel> {
        self.tcp_credentials(scope, Some(target))
            .await?
            .tunnel(self.roots.clone())
    }

    /// Approves the gateway's fixed SSH relay for the alias `host` and returns
    /// the mTLS stream to its upstream. `expected_port` is the TCP port the
    /// caller means to reach, when it named one.
    pub async fn ssh_relay(
        &self,
        host: &str,
        expected_port: Option<u16>,
    ) -> Result<TlsStream<TcpStream>> {
        #[derive(Deserialize)]
        struct ClientCertificate {
            certificate_pem: String,
            expires_at: u64,
            tcp_endpoint: String,
        }
        let tls_host = self
            .origin
            .domain()
            .context("missing TLS server name")?
            .to_owned();
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Shomei SSH client");
        let csr = params.serialize_request(&key)?.pem()?;
        let signed = self
            .sign_challenge(
                "start",
                &serde_json::json!({ "tcp_target": host, "client_csr_pem": csr }),
                &format!("SSH to {host} through the gateway's TCP relay"),
            )
            .await?;
        let grant: ClientCertificate = self.post("finish", &signed).await?;
        ensure!(
            grant.expires_at > shomei_core::unix_seconds()?,
            "the gateway client certificate has expired"
        );
        let port = ssh::endpoint_port(&grant.tcp_endpoint, &tls_host, expected_port)?;

        let certificate = CertificateDer::from_pem_slice(grant.certificate_pem.as_bytes())?;
        let private_key = PrivatePkcs8KeyDer::from(key.serialize_der()).into();
        let tls = TlsConnector::from(Arc::new(
            tls_client(self.roots.clone())?
                .with_client_auth_cert(vec![certificate], private_key)?,
        ));
        timeout(Duration::from_secs(10), async {
            let socket = TcpStream::connect((tls_host.as_str(), port))
                .await
                .context("connect to the TCP gateway")?;
            socket.set_nodelay(true)?;
            tls.connect(ServerName::try_from(tls_host)?, socket)
                .await
                .context("authenticate the TCP gateway with mTLS")
        })
        .await
        .context("TCP gateway connection timed out")?
    }

    /// Approves direct Tailscale SSH from this device, requested for `host`
    /// when the caller has one in mind. On success the device may connect for
    /// the gateway's approval window. Returns when that window ends, in Unix
    /// seconds, so a caller can tell later whether to ask again.
    pub async fn approve_tailscale_ssh(&self, host: Option<&str>) -> Result<u64> {
        let request = tailscale_request(host)?;
        let purpose = match host {
            Some(host) => format!("Tailscale SSH from this device, requested for {host}"),
            None => "Tailscale SSH from this device".to_owned(),
        };
        let signed = self
            .sign_challenge("tailscale/start", &request, &purpose)
            .await?;
        self.tailscale_approved("tailscale/finish", &signed).await
    }

    /// Asks for Tailscale SSH from this device to be approved on another
    /// device, with the key that `identity` records. Show the person the link
    /// and the code, wait with [`Client::remote_assertion`], and give its
    /// token to [`Client::tailscale_ssh_with`] from this same device.
    pub async fn remote_tailscale_approval(
        &self,
        host: Option<&str>,
        identity: &StaticIdentity,
    ) -> Result<RemoteApproval> {
        let mut body = remote_request(identity)?;
        body["tailscale"] = tailscale_request(host)?;
        self.open_remote(&body).await
    }

    /// Spends the token of an approval that
    /// [`Client::remote_tailscale_approval`] asked for. On success this
    /// device may connect for the gateway's approval window, and the result
    /// is when that ends, in Unix seconds.
    pub async fn tailscale_ssh_with(&self, token: &str) -> Result<u64> {
        let request = serde_json::json!({ "token": token });
        self.tailscale_approved("tailscale/remote", &request).await
    }

    async fn tailscale_approved(&self, step: &str, body: &impl Serialize) -> Result<u64> {
        #[derive(Deserialize)]
        struct TailscaleApproval {
            expires_at: u64,
        }
        let approval: TailscaleApproval = self.post(step, body).await?;
        ensure!(
            approval.expires_at > shomei_core::unix_seconds()?,
            "the Tailscale approval has expired"
        );
        Ok(approval.expires_at)
    }

    async fn sign_challenge(
        &self,
        step: &str,
        body: &impl Serialize,
        purpose: &str,
    ) -> Result<Assertion> {
        // Tell the gateway which key asks, so that it lists that person's
        // keys and not every enrolled one.
        let mut body = serde_json::to_value(body)?;
        if let (Some((id, _)), Some(fields)) = (&self.own, body.as_object_mut()) {
            fields.insert("credential".into(), id.as_ref().into());
        }
        let started: Started = self.post(step, &body).await?;
        ensure!(
            self.origin.domain() == Some(started.options.public_key.rp_id.as_str()),
            "gateway returned a different WebAuthn relying party"
        );
        let origin = self.origin.origin().ascii_serialization();
        block_in_place(|| self.prompt.approving(&origin, purpose));
        let credential = hardware::authenticate(
            self.origin.clone(),
            started.options,
            self.own.as_ref().map(|(_, credential)| credential.as_ref()),
            &self.prompt,
        )
        .await?;
        Ok(Assertion {
            challenge_id: started.challenge_id,
            credential,
        })
    }

    async fn post<T: DeserializeOwned>(&self, step: &str, body: &impl Serialize) -> Result<T> {
        let uri: Uri = self
            .origin
            .join(&format!("/_shomei/api/auth/{step}"))?
            .as_str()
            .parse()?;
        let request = Request::post(uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(body)?)))?;
        let (status, body) = timeout(Duration::from_secs(15), async {
            let response = self
                .http
                .request(request)
                .await
                .context("connect to the gateway")?;
            let status = response.status();
            let body = Limited::new(response.into_body(), 128 * 1024)
                .collect()
                .await
                .map_err(|error| anyhow::anyhow!("read gateway response: {error}"))?;
            Ok::<_, anyhow::Error>((status, body.to_bytes()))
        })
        .await
        .context("gateway response timed out")??;
        if !status.is_success() {
            let error = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|body| body["error"].as_str().map(str::to_owned))
                .map(|message| {
                    message
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(512)
                        .collect::<String>()
                });
            if let Some(error) = error {
                bail!("gateway returned {status}: {error}");
            }
            bail!("gateway returned {status}");
        }
        serde_json::from_slice(&body).context("invalid gateway response")
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn the_local_ca_is_only_selected_for_localhost() {
        let home = tempfile::tempdir().unwrap();
        let local = https_origin("https://localhost:8443").unwrap();
        let remote = https_origin("https://gateway.example.com:8443").unwrap();
        assert_eq!(localhost_ca(&local, Some(home.path())).unwrap(), None);
        let ca = home.path().join(".shomei/localhost-ca.pem");
        fs::create_dir_all(ca.parent().unwrap()).unwrap();
        fs::write(&ca, "ca").unwrap();
        assert_eq!(localhost_ca(&local, Some(home.path())).unwrap(), Some(ca));
        assert_eq!(localhost_ca(&remote, Some(home.path())).unwrap(), None);
    }

    #[test]
    fn a_remote_approval_keeps_its_secrets_and_takes_only_the_gateways_link() {
        let origin = https_origin("https://gateway.example.com:8443").unwrap();
        let approval = |url: &str, check: &str| RemoteApproval {
            url: url.parse().unwrap(),
            check: check.into(),
            expires_in: 300,
            approval: "Q29kZQ".into(),
            secret: "U2VjcmV0".into(),
        };
        let link = "https://gateway.example.com:8443/_shomei/approve/Q29kZQ";
        let good = approval(link, "AB2C-9XYZ");
        good.verify(&origin).unwrap();
        let shown = format!("{good:?}");
        assert!(shown.contains("AB2C-9XYZ"));
        assert!(!shown.contains("U2VjcmV0") && !shown.contains("approval:"));

        for url in [
            "https://elsewhere.example.com:8443/_shomei/approve/Q29kZQ",
            "https://gateway.example.com/_shomei/approve/Q29kZQ",
            "https://gateway.example.com:8443/_shomei/login",
            "https://gateway.example.com:8443/_shomei/approve/Other",
            "https://gateway.example.com:8443/_shomei/approve/Q29kZQ?next=x",
        ] {
            assert!(approval(url, "AB2C-9XYZ").verify(&origin).is_err(), "{url}");
        }
        for check in [
            "AB2C9XYZ",
            "AB2C-9XY",
            "ab2c-9xyz",
            "AB1C-9XYZ",
            "AB2C-9XYZ-",
        ] {
            assert!(approval(link, check).verify(&origin).is_err(), "{check}");
        }
    }
}
