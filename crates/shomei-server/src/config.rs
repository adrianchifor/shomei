use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use anyhow::{Context, Result, ensure};
use axum::http::{HeaderName, HeaderValue, uri::Authority};
use serde::Deserialize;
use shomei_core::MAX_TTL_SECONDS;
pub use shomei_core::{is_tailnet_ip, is_tailscale_target, validate_origin};
use url::Url;

use crate::http::{dashed, remove_headers};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub origin: Url,
    #[serde(default = "https_bind")]
    pub https_bind: SocketAddr,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    pub state_dir: PathBuf,
    pub identities_file: PathBuf,
    #[serde(default)]
    pub allow_yubikey_4: bool,
    #[serde(default)]
    pub allow_older_yubikey_5: bool,
    pub http_upstream: Option<Url>,
    #[serde(default)]
    pub forwarding: bool,
    #[serde(default = "http_forwarding")]
    pub http_forwarding: bool,
    #[serde(default)]
    pub scopes: BTreeMap<String, crate::forward::Scope>,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub http_upstreams: Vec<HttpUpstreamConfig>,
    #[serde(default)]
    pub tcp_upstreams: BTreeMap<String, String>,
    pub protected_paths: Option<Vec<ProtectedPath>>,
    #[serde(default)]
    pub protected_session_ttl_seconds: u64,
    pub user_header: Option<String>,
    #[serde(default)]
    pub user_headers: UserHeaderTable,
    pub user_headers_file: Option<PathBuf>,
    #[serde(default = "session_ttl")]
    pub session_ttl_seconds: u64,
    #[serde(default)]
    pub user_ttls: UserTtlTable,
    pub user_ttls_file: Option<PathBuf>,
    #[serde(default)]
    pub tcp: TcpConfig,
    pub tailscale_ssh: Option<TailscaleSshConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub ui: crate::ui::UiConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpUpstreamConfig {
    pub hostname: Option<String>,
    pub upstream: Url,
    pub protected_paths: Option<Vec<ProtectedPath>>,
    pub protected_session_ttl_seconds: Option<u64>,
    pub user_header: Option<String>,
    #[serde(default)]
    pub user_headers: UserHeaderTable,
    pub user_headers_file: Option<PathBuf>,
}

/// The lifetimes one user gets in place of the gateway's own. Each replaces
/// the setting it is named after, for approvals by that user's keys.
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserTtl {
    /// In place of `session_ttl_seconds`.
    pub session_ttl_seconds: Option<u64>,
    /// In place of `tcp.cert_ttl_seconds`.
    pub tcp_cert_ttl_seconds: Option<u64>,
    /// In place of `tailscale_ssh.ttl_seconds`.
    pub tailscale_ssh_ttl_seconds: Option<u64>,
}

/// `user_ttls` as written: user name, then that user's lifetimes.
pub type UserTtlTable = BTreeMap<String, UserTtl>;

/// The lifetimes that users have in place of the gateway's own.
#[derive(Clone)]
pub struct UserTtls {
    file: Option<PathBuf>,
    /// Each setting of [`UserTtl`] by name, and whether this gateway issues
    /// what it is a lifetime for.
    offered: [(&'static str, bool); 3],
    table: Arc<RwLock<UserTtlValues>>,
}

/// What `user_ttls` or the file at `user_ttls_file` last said.
#[derive(Default)]
struct UserTtlValues {
    users: HashMap<String, UserTtl>,
    digest: Option<[u8; 32]>,
}

impl UserTtls {
    /// The lifetimes in `user_ttls`, or none until [`reload`](Self::reload)
    /// has read the file at `user_ttls_file`.
    pub fn parse(config: &Config) -> Result<Self> {
        ensure!(
            config.user_ttls.is_empty() || config.user_ttls_file.is_none(),
            "set user_ttls or user_ttls_file, not both"
        );
        let ttls = Self {
            file: config.user_ttls_file.clone(),
            offered: [
                (
                    "session_ttl_seconds",
                    config.http_upstream_count() != 0
                        || (config.forwarding && config.http_forwarding),
                ),
                ("tcp_cert_ttl_seconds", config.tcp_enabled()),
                ("tailscale_ssh_ttl_seconds", config.tailscale_ssh.is_some()),
            ],
            table: Arc::default(),
        };
        ttls.replace(&config.user_ttls, None)?;
        Ok(ttls)
    }

    fn replace(&self, entries: &UserTtlTable, digest: Option<[u8; 32]>) -> Result<()> {
        for (user, ttl) in entries {
            ensure!(
                shomei_core::is_user_name(user),
                "invalid user name {user:?} in user TTLs"
            );
            let set = [
                ttl.session_ttl_seconds,
                ttl.tcp_cert_ttl_seconds,
                ttl.tailscale_ssh_ttl_seconds,
            ];
            for ((name, offered), seconds) in self.offered.into_iter().zip(set) {
                let Some(seconds) = seconds else { continue };
                ensure!(
                    (1..=MAX_TTL_SECONDS).contains(&seconds),
                    "{name} for user {user:?} must be 1 to {MAX_TTL_SECONDS} seconds"
                );
                // A lifetime for something the gateway does not offer is a mistake.
                ensure!(
                    offered,
                    "{name} is set for user {user:?}, but this gateway does not issue it"
                );
            }
        }
        let mut table = self
            .table
            .write()
            .map_err(|_| anyhow::anyhow!("user TTL table poisoned"))?;
        table.users = entries
            .iter()
            .map(|(user, ttl)| (user.clone(), *ttl))
            .collect();
        table.digest = digest;
        Ok(())
    }

    pub fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    /// Reads `user_ttls_file` again if it changed, and reports whether it
    /// had. An invalid file is an error and leaves the last table in place. A
    /// missing file empties the table, as its operator removed every entry.
    pub fn reload(&self) -> Result<bool> {
        let Some(path) = &self.file else {
            return Ok(false);
        };
        let contents = read_user_table(path, "user TTLs")?;
        let digest = shomei_core::sha256(contents.as_bytes());
        let current = self
            .table
            .read()
            .map_err(|_| anyhow::anyhow!("user TTL table poisoned"))?
            .digest;
        if current == Some(digest) {
            return Ok(false);
        }
        let entries: UserTtlTable = toml::from_str(&contents)
            .with_context(|| format!("parse user TTLs file {}", path.display()))?;
        self.replace(&entries, Some(digest))?;
        Ok(true)
    }

    /// What `user` has in place of the gateway's lifetimes.
    pub fn get(&self, user: Option<&str>) -> UserTtl {
        // A poisoned table still holds the last lifetimes it was given.
        let table = self.table.read().unwrap_or_else(|table| table.into_inner());
        user.and_then(|user| table.users.get(user))
            .copied()
            .unwrap_or_default()
    }
}

/// The contents of a per-user table file that is read again as it changes,
/// or nothing when the file is gone.
fn read_user_table(path: &Path, what: &str) -> Result<String> {
    let mut contents = String::new();
    match fs::File::open(path) {
        Ok(file) => {
            file.take(MAX_USER_TABLE_BYTES + 1)
                .read_to_string(&mut contents)
                .with_context(|| format!("read {what} file {}", path.display()))?;
            ensure!(
                contents.len() as u64 <= MAX_USER_TABLE_BYTES,
                "{what} file exceeds size limit"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("open {what} file {}", path.display()));
        }
    }
    Ok(contents)
}

/// `user_headers` as written: user name, then header name, then its value.
pub type UserHeaderTable = BTreeMap<String, BTreeMap<String, String>>;

const MAX_USER_TABLE_BYTES: u64 = 1024 * 1024;

/// The request headers that tell an upstream who approved a request.
#[derive(Clone)]
pub struct UserHeaders {
    user: HeaderName,
    file: Option<PathBuf>,
    table: Arc<RwLock<UserHeaderValues>>,
}

/// What `user_headers` or the file at `user_headers_file` last said.
#[derive(Default)]
struct UserHeaderValues {
    extra: HashMap<String, Vec<(HeaderName, HeaderValue)>>,
    /// Every header name the table has held since the gateway started. They
    /// are removed from incoming requests, so a name that leaves the file
    /// does not become one a client can set.
    names: Vec<HeaderName>,
    digest: Option<[u8; 32]>,
}

fn user_header_name(name: &str) -> Result<HeaderName> {
    let header: HeaderName = name
        .parse()
        .ok()
        .with_context(|| format!("invalid user header name {name:?}"))?;
    // The gateway or the HTTP connection gives these their meaning.
    ensure!(
        ![
            "authorization",
            "connection",
            "content-length",
            "cookie",
            "forwarded",
            "host",
            "keep-alive",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "x-forwarded-host",
            "x-forwarded-proto",
            crate::http::approval::HEADER,
        ]
        .contains(&&*dashed(header.as_str())),
        "user header {name:?} is reserved"
    );
    Ok(header)
}

impl UserHeaders {
    /// `user_header` carries the user's name. `user_headers` adds more for the
    /// users it lists, or the file at `user_headers_file` does once
    /// [`reload`](Self::reload) has read it.
    pub fn parse(
        user_header: Option<&str>,
        user_headers: &UserHeaderTable,
        user_headers_file: Option<&Path>,
    ) -> Result<Option<Self>> {
        let Some(user_header) = user_header else {
            ensure!(
                user_headers.is_empty() && user_headers_file.is_none(),
                "user_headers and user_headers_file require user_header"
            );
            return Ok(None);
        };
        ensure!(
            user_headers.is_empty() || user_headers_file.is_none(),
            "set user_headers or user_headers_file, not both"
        );
        let headers = Self {
            user: user_header_name(user_header)?,
            file: user_headers_file.map(Path::to_owned),
            table: Arc::default(),
        };
        headers.replace(user_headers, None)?;
        Ok(Some(headers))
    }

    fn replace(&self, entries: &UserHeaderTable, digest: Option<[u8; 32]>) -> Result<()> {
        let mut extra = HashMap::new();
        let mut names = Vec::new();
        for (person, headers) in entries {
            ensure!(
                shomei_core::is_user_name(person),
                "invalid user name {person:?} in user headers"
            );
            let mut values = Vec::new();
            for (header, value) in headers {
                let header = user_header_name(header)?;
                ensure!(
                    dashed(header.as_str()) != dashed(self.user.as_str()),
                    "user headers cannot set the user header {}",
                    self.user
                );
                let value = HeaderValue::from_str(value)
                    .ok()
                    .filter(|value| !value.is_empty())
                    .with_context(|| format!("invalid value for user header {header}"))?;
                if !names.contains(&header) {
                    names.push(header.clone());
                }
                values.push((header, value));
            }
            extra.insert(person.clone(), values);
        }
        let mut table = self
            .table
            .write()
            .map_err(|_| anyhow::anyhow!("user header table poisoned"))?;
        table.extra = extra;
        for name in names {
            if !table.names.contains(&name) {
                table.names.push(name);
            }
        }
        table.digest = digest;
        Ok(())
    }

    pub fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    /// Whether `other` is this same table, as the aliases of one site share.
    pub fn same_table(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.table, &other.table)
    }

    /// Reads `user_headers_file` again if it changed, and reports whether it
    /// had. An invalid file is an error and leaves the last table in place. A
    /// missing file empties the table, as its operator removed every entry.
    pub fn reload(&self) -> Result<bool> {
        let Some(path) = &self.file else {
            return Ok(false);
        };
        let contents = read_user_table(path, "user headers")?;
        let digest = shomei_core::sha256(contents.as_bytes());
        let current = self
            .table
            .read()
            .map_err(|_| anyhow::anyhow!("user header table poisoned"))?
            .digest;
        if current == Some(digest) {
            return Ok(false);
        }
        let entries: UserHeaderTable = toml::from_str(&contents)
            .with_context(|| format!("parse user headers file {}", path.display()))?;
        self.replace(&entries, Some(digest))?;
        Ok(true)
    }

    /// Replaces whatever the client sent in these headers with the identity
    /// of `user`, or with nothing for a request nobody approved.
    pub fn apply(&self, headers: &mut axum::http::HeaderMap, user: Option<&str>) {
        // A poisoned table names no one, and still drops what the client sent.
        let table = self.table.read().unwrap_or_else(|table| table.into_inner());
        remove_headers(headers, |name| {
            let named = |header: &HeaderName| dashed(header.as_str()) == name;
            named(&self.user) || table.names.iter().any(named)
        });
        let Some(user) = user else {
            return;
        };
        if let Ok(value) = HeaderValue::from_str(user) {
            headers.insert(self.user.clone(), value);
        }
        for (name, value) in table.extra.get(user).into_iter().flatten() {
            headers.insert(name.clone(), value.clone());
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum ProtectedPath {
    Path(String),
    Rule(ProtectedPathRule),
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedPathRule {
    path: String,
    session_ttl_seconds: Option<u64>,
}

impl ProtectedPath {
    pub fn path(&self) -> &str {
        match self {
            Self::Path(path) => path,
            Self::Rule(rule) => &rule.path,
        }
    }

    pub fn session_ttl(&self, default: u64) -> u64 {
        match self {
            Self::Path(_) => default,
            Self::Rule(rule) => rule.session_ttl_seconds.unwrap_or(default),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn parse(value: &str, default_port: Option<u16>) -> Result<Self> {
        let authority = match value.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]").parse()?,
            Err(_) => value.parse()?,
        };
        Self::from_authority(&authority, default_port).context("invalid host or port")
    }

    pub fn from_authority(authority: &Authority, default_port: Option<u16>) -> Option<Self> {
        let (host, port) = crate::forward::target(authority, default_port)?;
        let host = match host.parse::<IpAddr>() {
            Ok(ip) => ip.to_canonical().to_string(),
            Err(_) => host.trim_end_matches('.').to_ascii_lowercase(),
        };
        Some(Self { host, port })
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(output, "[{}]:{}", self.host, self.port)
        } else {
            write!(output, "{}:{}", self.host, self.port)
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub https_connections: usize,
    pub tcp_connections: usize,
    pub tls_handshakes: usize,
    pub http_requests: usize,
    pub auth_workers: usize,
    pub pending_challenges: usize,
    pub pending_per_ip: usize,
    pub per_ip_percent: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            https_connections: 4096,
            tcp_connections: 4096,
            tls_handshakes: 512,
            http_requests: 8192,
            auth_workers: 32,
            pending_challenges: 8192,
            pending_per_ip: 128,
            per_ip_percent: 25,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TcpConfig {
    pub bind: SocketAddr,
    pub upstream: Option<String>,
    pub ssh_host: Option<String>,
    pub public_port: Option<u16>,
    pub cert_ttl_seconds: u64,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([0, 0, 0, 0], 9443)),
            upstream: None,
            ssh_host: None,
            public_port: None,
            cert_ttl_seconds: tcp_ttl(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailscaleSshConfig {
    pub target: Option<String>,
    pub posture_attribute: String,
    pub oauth_client_id: String,
    pub oauth_client_secret_file: PathBuf,
    #[serde(default = "tailscale_socket")]
    pub socket: PathBuf,
    #[serde(default = "tcp_ttl")]
    pub ttl_seconds: u64,
}

impl Config {
    pub fn tcp_enabled(&self) -> bool {
        self.forwarding || self.tcp.upstream.is_some() || !self.tcp_upstreams.is_empty()
    }

    pub fn http_upstream_count(&self) -> usize {
        self.http_upstreams.len() + usize::from(self.http_upstream.is_some())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let contents = fs::read_to_string(path).context("read config")?;
        let config: Self = toml::from_str(&contents).context("parse config")?;
        validate_origin(&config.origin)?;
        config.ui.validate()?;
        ensure!(
            !config.allow_yubikey_4 || config.origin.domain() == Some("localhost"),
            "YubiKey 4 support requires a localhost HTTPS origin"
        );
        ensure!(
            config.http_upstream_count() != 0
                || config.tcp_enabled()
                || config.tailscale_ssh.is_some(),
            "configure an upstream, a forward proxy, or Tailscale SSH"
        );
        ensure!(
            (1..=MAX_TTL_SECONDS).contains(&config.session_ttl_seconds),
            "session TTL must be 1 to {MAX_TTL_SECONDS} seconds"
        );
        let limits = &config.limits;
        ensure!(
            [
                limits.https_connections,
                limits.tcp_connections,
                limits.tls_handshakes,
                limits.http_requests,
                limits.pending_challenges,
                limits.pending_per_ip
            ]
            .into_iter()
            .all(|limit| (1..=65_536).contains(&limit))
                && (1..=128).contains(&limits.auth_workers)
                && limits.pending_per_ip <= limits.pending_challenges
                && (1..=100).contains(&limits.per_ip_percent),
            "invalid capacity limits"
        );
        validate_http_site(
            config.http_upstream.as_ref(),
            config.protected_paths.as_deref(),
            config.protected_session_ttl_seconds,
        )?;
        ensure!(
            config.http_upstream.is_some() || config.user_header.is_none(),
            "user_header requires an HTTP upstream"
        );
        UserHeaders::parse(
            config.user_header.as_deref(),
            &config.user_headers,
            config.user_headers_file.as_deref(),
        )?;
        ensure!(
            !config.forwarding || !config.scopes.is_empty(),
            "forwarding requires at least one destination scope"
        );
        UserTtls::parse(&config)?;
        crate::forward::validate_scopes(&config.scopes)?;
        let port = config.origin.port_or_known_default();
        let canonical = Endpoint::parse(
            config.origin.domain().context("missing gateway hostname")?,
            port,
        )?;
        let mut names = HashSet::new();
        for host in &config.hostnames {
            let host = Endpoint::parse(host, port)
                .with_context(|| format!("invalid hostname {host:?}"))?;
            if host != canonical {
                ensure!(names.insert(host), "duplicate gateway hostname");
            }
        }
        let mut upstream_names = HashSet::new();
        let mut has_default = config.http_upstream.is_some();
        for site in &config.http_upstreams {
            if let Some(host) = &site.hostname {
                let host = Endpoint::parse(host, port)
                    .with_context(|| format!("invalid HTTP hostname {host:?}"))?;
                ensure!(
                    upstream_names.insert(host),
                    "duplicate reverse HTTP hostname"
                );
            } else {
                ensure!(!has_default, "only one HTTP upstream can omit hostname");
                ensure!(
                    !config.hostnames.is_empty()
                        || (!config.forwarding && config.http_upstream_count() == 1),
                    "an HTTP upstream without hostname requires hostnames for routing"
                );
                has_default = true;
            }
            validate_http_site(
                Some(&site.upstream),
                site.protected_paths.as_deref(),
                site.protected_session_ttl_seconds
                    .unwrap_or(config.protected_session_ttl_seconds),
            )?;
            UserHeaders::parse(
                site.user_header.as_deref(),
                &site.user_headers,
                site.user_headers_file.as_deref(),
            )?;
        }
        if has_default {
            ensure!(
                !upstream_names.contains(&canonical)
                    || names.iter().any(|host| !upstream_names.contains(host)),
                "the default HTTP upstream needs a hostname without a named upstream"
            );
        }
        let mut tcp_names = HashSet::new();
        for (host, upstream) in &config.tcp_upstreams {
            ensure!(
                tcp_names.insert(Endpoint::parse(host, None)?),
                "duplicate reverse TCP destination"
            );
            Endpoint::parse(upstream, None).context("invalid TCP upstream")?;
        }
        let tcp = &config.tcp;
        if let Some(upstream) = &tcp.upstream {
            let endpoint: Authority = upstream.parse().context("parse fixed TCP upstream")?;
            ensure!(
                !endpoint.as_str().contains('@')
                    && endpoint.port_u16().is_some_and(|port| port != 0),
                "TCP upstream must have a host and port"
            );
        }
        ensure!(
            (1..=MAX_TTL_SECONDS).contains(&tcp.cert_ttl_seconds),
            "TCP certificate TTL must be 1 to {MAX_TTL_SECONDS} seconds"
        );
        ensure!(
            tcp.public_port.unwrap_or(tcp.bind.port()) != 0,
            "TCP public port must be nonzero"
        );
        if let Some(host) = &tcp.ssh_host {
            ensure!(
                tcp.upstream.is_some(),
                "TCP SSH host alias requires tcp.upstream"
            );
            ensure!(
                host.parse::<IpAddr>().is_ok()
                    || (!host.is_empty()
                        && host.len() <= 253
                        && !host.starts_with('-')
                        && host.bytes().all(|byte| byte.is_ascii_alphanumeric()
                            || matches!(byte, b'.' | b'-' | b'_'))),
                "invalid TCP SSH host alias"
            );
        }
        if let Some(tailscale) = &config.tailscale_ssh {
            ensure!(
                is_tailnet_ip(config.https_bind.ip())
                    && config.origin.domain() != Some("localhost"),
                "Tailscale SSH requires HTTPS to bind directly to a Tailscale IP"
            );
            ensure!(
                tailscale.target.as_deref().is_none_or(is_tailscale_target),
                "invalid Tailscale SSH target"
            );
            ensure!(
                tailscale.posture_attribute.len() <= 128
                    && tailscale
                        .posture_attribute
                        .strip_prefix("custom:")
                        .is_some_and(|name| {
                            !name.is_empty()
                                && name.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':')
                                })
                        }),
                "invalid Tailscale custom posture attribute"
            );
            ensure!(
                (1..=MAX_TTL_SECONDS).contains(&tailscale.ttl_seconds),
                "Tailscale approval TTL must be 1 to {MAX_TTL_SECONDS} seconds"
            );
        }
        Ok(config)
    }
}

fn validate_http_site(
    upstream: Option<&Url>,
    paths: Option<&[ProtectedPath]>,
    default_ttl: u64,
) -> Result<()> {
    ensure!(
        default_ttl <= MAX_TTL_SECONDS,
        "protected path session TTL must be 0 to {MAX_TTL_SECONDS} seconds"
    );
    if let Some(upstream) = upstream {
        ensure!(
            matches!(upstream.scheme(), "http" | "https")
                && upstream.host().is_some()
                && upstream.username().is_empty()
                && upstream.password().is_none()
                && upstream.path() == "/"
                && upstream.query().is_none()
                && upstream.fragment().is_none(),
            "HTTP upstream must be an HTTP or HTTPS origin"
        );
    }
    let valid_path = |path: &str| {
        path.len() <= 1024
            && !path.ends_with('/')
            && http_path_is_unambiguous(path)
            && !http_path_matches(path, "/_shomei")
    };
    if let Some(paths) = paths {
        ensure!(
            upstream.is_some(),
            "protected_paths requires an HTTP upstream"
        );
        ensure!(
            !paths.is_empty(),
            "protected_paths must contain at least one path"
        );
        let mut seen = HashSet::new();
        for rule in paths {
            let path = rule.path();
            ensure!(valid_path(path), "invalid protected path {path:?}");
            ensure!(
                seen.insert(path.to_ascii_lowercase()),
                "duplicate protected path {path:?}"
            );
            ensure!(
                rule.session_ttl(default_ttl) <= MAX_TTL_SECONDS,
                "protected path session TTL must be 0 to {MAX_TTL_SECONDS} seconds"
            );
        }
    }
    Ok(())
}

pub(crate) fn http_path_is_unambiguous(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b'~')
        })
        && !path.split('/').any(|segment| segment.ends_with('.'))
}

pub(crate) fn http_path_matches(path: &str, prefix: &str) -> bool {
    path.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        && matches!(path.as_bytes().get(prefix.len()), None | Some(b'/' | b'.'))
}

fn https_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8443))
}

fn http_forwarding() -> bool {
    true
}

fn session_ttl() -> u64 {
    600
}

fn tcp_ttl() -> u64 {
    300
}

fn tailscale_socket() -> PathBuf {
    "/var/run/tailscale/tailscaled.sock".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_configs_load_and_the_example_names_only_real_settings() {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        for file in [
            "shomei.example.toml",
            "fixtures/deploy/shomei.toml",
            "fixtures/ssh/shomei.toml",
        ] {
            if let Err(error) = Config::load(&root.join(file)) {
                panic!("{file}: {error:#}");
            }
        }

        let example = fs::read_to_string(root.join("shomei.example.toml")).unwrap();
        let is_setting = |line: &str| {
            let key = |name: &str| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            };
            (line.starts_with('[') && line.ends_with(']'))
                || line.starts_with('"')
                || line.split_once(" = ").is_some_and(|(name, _)| key(name))
        };
        let mut optional = 0;
        let enabled: String = example
            .lines()
            .map(|line| match line.strip_prefix("# ") {
                Some(setting) if is_setting(setting) => {
                    optional += 1;
                    setting
                }
                _ => line,
            })
            .flat_map(|line| [line, "\n"])
            .collect();
        assert!(
            optional > 30,
            "the example's optional settings were not found"
        );
        if let Err(error) = toml::from_str::<Config>(&enabled) {
            panic!("shomei.example.toml with every setting enabled: {error}");
        }
        for table in [
            "http_upstreams",
            "tcp_upstreams",
            "tcp",
            "scopes.fleet",
            "tailscale_ssh",
        ] {
            assert!(
                enabled.contains(&format!("\n[{table}]"))
                    || enabled.contains(&format!("\n[[{table}]]"))
            );
        }
    }

    #[test]
    fn hostless_http_upstreams_need_aliases_when_forwarding_or_multi_site() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shomei.toml");
        let config = r#"
origin = "https://localhost:8443"
tls_cert = "tls.pem"
tls_key = "tls-key.pem"
state_dir = "state"
identities_file = "identities"
forwarding = false

[[http_upstreams]]
upstream = "http://app:8080"

[scopes.web]
cidrs = ["10.0.0.0/8"]
ports = [443]
"#;
        fs::write(&file, config).unwrap();
        let loaded = Config::load(&file).unwrap();
        assert!(!loaded.forwarding);
        let enabled = config.replace("forwarding = false", "forwarding = true");
        fs::write(&file, &enabled).unwrap();
        assert!(Config::load(&file).is_err());
        fs::write(
            &file,
            enabled.replace(
                "forwarding = true",
                "forwarding = true\nhostnames = [\"app.example.test\"]",
            ),
        )
        .unwrap();
        assert!(Config::load(&file).is_ok());
        fs::write(&file, format!("{config}\n[[http_upstreams]]\nhostname = \"other.example.test\"\nupstream = \"http://other:8080\"\n")).unwrap();
        assert!(Config::load(&file).is_err());
    }

    #[test]
    fn per_ip_percent_is_a_percentage() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shomei.toml");
        let config = r#"
origin = "https://localhost:8443"
tls_cert = "tls.pem"
tls_key = "tls-key.pem"
state_dir = "state"
identities_file = "identities"
http_upstream = "http://app:8080"
"#;
        fs::write(&file, config).unwrap();
        assert_eq!(Config::load(&file).unwrap().limits.per_ip_percent, 25);
        for (percent, valid) in [(0, false), (1, true), (100, true), (101, false)] {
            fs::write(
                &file,
                format!("{config}\n[limits]\nper_ip_percent = {percent}\n"),
            )
            .unwrap();
            assert_eq!(Config::load(&file).is_ok(), valid, "{percent}");
        }
    }

    #[test]
    fn selective_paths_require_an_http_upstream_and_valid_paths() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shomei.toml");
        let config = r#"
origin = "https://localhost:8443"
tls_cert = "tls.pem"
tls_key = "tls-key.pem"
state_dir = "state"
identities_file = "identities"
http_upstream = "http://app:8080"
protected_paths = ["/api/deploy"]
"#;
        fs::write(&file, config).unwrap();
        assert!(Config::load(&file).is_ok());
        for invalid in [
            config.replace("[\"/api/deploy\"]", "[]"),
            config.replace(
                "protected_paths",
                "browser_approval_ttl_seconds = 60\nprotected_paths",
            ),
            config.replace("[\"/api/deploy\"]", "[\"/api//deploy\"]"),
            config.replace("[\"/api/deploy\"]", "[\"/_SHOMEI\"]"),
            config.replace("http_upstream = \"http://app:8080\"", ""),
        ] {
            fs::write(&file, invalid).unwrap();
            assert!(Config::load(&file).is_err());
        }
    }

    #[test]
    fn user_ttls_name_valid_users_and_lifetimes_the_gateway_issues() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shomei.toml");
        let config = r#"
origin = "https://localhost:8443"
tls_cert = "tls.pem"
tls_key = "tls-key.pem"
state_dir = "state"
identities_file = "identities"
http_upstream = "http://app:8080"

[tcp]
upstream = "sshd:22"

[user_ttls."alice@example.com"]
session_ttl_seconds = 28800
tcp_cert_ttl_seconds = 3600

[user_ttls."bob@example.com"]
"#;
        fs::write(&file, config).unwrap();
        let loaded = Config::load(&file).unwrap();
        let alice = loaded.user_ttls["alice@example.com"];
        assert_eq!(alice.session_ttl_seconds, Some(28800));
        assert_eq!(alice.tcp_cert_ttl_seconds, Some(3600));
        assert_eq!(alice.tailscale_ssh_ttl_seconds, None);
        // A file in place of the table is read when the gateway starts.
        let (table, _) = config.split_once("[user_ttls.").unwrap();
        fs::write(
            &file,
            table.replace(
                "http_upstream =",
                "user_ttls_file = \"ttls.toml\"\nhttp_upstream =",
            ),
        )
        .unwrap();
        assert!(Config::load(&file).is_ok());
        for invalid in [
            config.replace("28800", "0"),
            config.replace("3600", "432001"),
            config.replace("alice@example.com", "alice example"),
            config.replace("tcp_cert_ttl_seconds", "ssh_ttl_seconds"),
            config.replace(
                "http_upstream =",
                "user_ttls_file = \"ttls.toml\"\nhttp_upstream =",
            ),
            // Nothing here issues these.
            config.replace("tcp_cert_ttl_seconds", "tailscale_ssh_ttl_seconds"),
            config.replace("upstream = \"sshd:22\"", ""),
            config
                .replace("http_upstream = \"http://app:8080\"", "")
                .replace("[tcp]", "[tcp]\nssh_host = \"deploy\""),
        ] {
            fs::write(&file, invalid).unwrap();
            assert!(Config::load(&file).is_err());
        }
    }

    #[test]
    fn forward_only_requires_a_nonempty_destination_policy() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shomei.toml");
        let config = r#"
origin = "https://gateway.example.com:8443"
tls_cert = "tls.pem"
tls_key = "tls-key.pem"
state_dir = "state"
identities_file = "identities"

forwarding = true

[tcp]
cert_ttl_seconds = 300

[scopes.fleet]
dns_suffixes = ["internal.example.com"]
cidrs = ["10.42.0.0/16", "fd00:42::/48"]
ports = [22, 443]
"#;
        fs::write(&file, config).unwrap();
        assert_eq!(Config::load(&file).unwrap().tcp.bind.port(), 9443);
        for invalid in [
            config.replace("300", "432001"),
            config.replace("[scopes.fleet]", "[forward.scopes.fleet]"),
            config.replace("\"10.42.0.0/16\", \"fd00:42::/48\"", ""),
            config.replace("22, 443", "0, 443"),
            config.replace("internal.example.com", "*.example.com"),
        ] {
            fs::write(&file, invalid).unwrap();
            assert!(Config::load(&file).is_err());
        }
    }

    #[test]
    fn tailscale_approval_can_run_without_a_relay_and_requires_a_tailnet_bind() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shomei.toml");
        let config = r#"
origin = "https://shomei.example.ts.net:8443"
https_bind = "100.90.0.1:8443"
tls_cert = "tls.pem"
tls_key = "tls-key.pem"
state_dir = "state"
identities_file = "identities"

[tailscale_ssh]
target = "deploy.example.ts.net"
posture_attribute = "custom:shomei_ssh_deploy"
oauth_client_id = "test-client"
oauth_client_secret_file = "secret"
"#;
        fs::write(&file, config).unwrap();
        let loaded = Config::load(&file).unwrap();
        assert_eq!(loaded.tailscale_ssh.unwrap().ttl_seconds, 300);
        for invalid in [
            config.replace("100.90.0.1:8443", "0.0.0.0:8443"),
            config.replace("deploy.example.ts.net", "ssh.example.com"),
            config.replace("custom:shomei_ssh_deploy", "node:os"),
        ] {
            fs::write(&file, invalid).unwrap();
            assert!(Config::load(&file).is_err());
        }
    }
}
