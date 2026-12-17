pub(crate) mod approval;
mod remote;
pub(crate) mod stall;

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, RawQuery, Request, State},
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri,
        header::{self, *},
        uri::Authority,
    },
    middleware::{self, Next},
    response::{AppendHeaders, Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body::Frame;
use http_body_util::BodyExt;
use hyper::{
    body::Incoming,
    service::{Service, service_fn},
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
    service::TowerToHyperService,
};
use ring::{digest, rand::SystemRandom};
use serde::Deserialize;
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;
use webauthn_rs::prelude::{CredentialID, PublicKeyCredential};

use crate::{
    Capacity, Slot, accept_tls,
    auth::{ApiError, Asking, Auth, Grant, SignedChallenge, User},
    config::{Config, Endpoint, HttpUpstreamConfig, ProtectedPath, UserHeaders, UserTtl, UserTtls},
    session::{Sessions, session_value},
    tailscale::TailscaleSsh,
    tls::csr_key,
    ui::Ui,
};

const PREFIX: &str = "/_shomei";
const NO_STORE: HeaderValue = HeaderValue::from_static("private, no-store");
const HTTP2_IDLE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });

pub struct App {
    pub(crate) auth: Arc<Auth>,
    origin: String,
    canonical: Endpoint,
    hosts: HashSet<Endpoint>,
    hostnames: HashSet<String>,
    forwarding: bool,
    http_forwarding: bool,
    allow_unlisted_host: bool,
    upstreams: HashMap<Endpoint, HttpUpstream>,
    http_client: Client<HttpsConnector<HttpConnector>, Body>,
    tickets: Mutex<HashMap<Uuid, LoginTicket>>,
    ui: Ui,
    approvals: approval::Approvals,
    remotes: remote::Remotes,
    ticket_limit: usize,
    forward: Option<ForwardAccess>,
    tailscale: Option<TailscaleSsh>,
    session_ttl: u64,
    user_ttls: UserTtls,
    auth_workers: Arc<Semaphore>,
    http_requests: Capacity,
    pub(crate) connections: Capacity,
    https_tunnels: Capacity,
}

struct ForwardAccess {
    gateway: Arc<crate::forward::Gateway>,
    endpoint: String,
    http_sessions: Vec<Sessions>,
    requests: Capacity,
}

#[derive(Clone, Copy)]
struct Peer(IpAddr);

#[derive(Clone)]
struct RequestHost(Endpoint);

struct LoginTicket {
    host: Endpoint,
    next: String,
    state: String,
    generation: u64,
    user: User,
    deadline: Instant,
}

impl Peer {
    fn challenge_key(self) -> IpAddr {
        crate::client_key(self.0)
    }
}

struct HttpUpstream {
    origin: Uri,
    protected_paths: Option<Vec<ProtectedPath>>,
    protected_session_ttl_seconds: u64,
    user_headers: Option<UserHeaders>,
    sessions: Sessions,
}

pub fn app(
    config: Config,
    forward: Option<Arc<crate::forward::Gateway>>,
) -> Result<(Router, Arc<App>)> {
    let state = state(config, forward)?;
    Ok((routes(state.clone()), state))
}

fn state(config: Config, forward: Option<Arc<crate::forward::Gateway>>) -> Result<Arc<App>> {
    let auth = Auth::new(
        &config.origin,
        &config.state_dir,
        &config.identities_file,
        &config.limits,
        config.allow_yubikey_4,
        config.allow_older_yubikey_5,
    )?;
    state_with_auth(config, auth, forward)
}

fn state_with_auth(
    config: Config,
    auth: Auth,
    forward: Option<Arc<crate::forward::Gateway>>,
) -> Result<Arc<App>> {
    let user_ttls = UserTtls::parse(&config)?;
    // The file must be there and valid for the gateway to start.
    if let Some(path) = user_ttls.file().filter(|path| !path.exists()) {
        anyhow::bail!("missing user TTLs file {}", path.display());
    }
    user_ttls.reload()?;
    let forwarding = config.forwarding;
    let http_forwarding = forwarding && config.http_forwarding;
    let allow_unlisted_host = !forwarding && config.http_upstream_count() == 1;
    let hostname = config.origin.domain().context("missing proxy hostname")?;
    let port = config.origin.port_or_known_default();
    let canonical = Endpoint::parse(hostname, port)?;
    let mut hosts = HashSet::from([canonical.clone()]);
    for host in config.hostnames {
        hosts.insert(Endpoint::parse(&host, port)?);
    }
    let mut upstreams = HashMap::new();
    let sessions = |host: &Endpoint| -> Result<Sessions> {
        let sessions = Sessions::new()?;
        Ok(if *host == canonical {
            sessions
        } else {
            sessions.for_port(host.port)
        })
    };
    let mut sites = config.http_upstreams;
    if let Some(origin) = config.http_upstream {
        sites.push(HttpUpstreamConfig {
            hostname: None,
            upstream: origin,
            protected_paths: config.protected_paths,
            protected_session_ttl_seconds: None,
            user_header: config.user_header,
            user_headers: config.user_headers,
            user_headers_file: config.user_headers_file,
        });
    }
    sites.sort_by_key(|site| site.hostname.is_some());
    let mut reverse_upstreams = Vec::new();
    for site in sites {
        let origin = site.upstream.as_str().parse::<Uri>()?;
        reverse_upstreams.push(Endpoint {
            host: site
                .upstream
                .host_str()
                .context("missing upstream host")?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            port: site
                .upstream
                .port_or_known_default()
                .context("missing upstream port")?,
        });
        let protected_session_ttl_seconds = site
            .protected_session_ttl_seconds
            .unwrap_or(config.protected_session_ttl_seconds);
        let user_headers = UserHeaders::parse(
            site.user_header.as_deref(),
            &site.user_headers,
            site.user_headers_file.as_deref(),
        )?;
        if let Some(headers) = &user_headers {
            // The file must be there and valid for the gateway to start.
            if let Some(path) = headers.file().filter(|path| !path.exists()) {
                anyhow::bail!("missing user headers file {}", path.display());
            }
            headers.reload()?;
        }
        if let Some(host) = site.hostname {
            let host = Endpoint::parse(&host, port)?;
            hosts.insert(host.clone());
            if allow_unlisted_host {
                for alias in hosts.iter().filter(|alias| **alias != host) {
                    upstreams.insert(
                        alias.clone(),
                        HttpUpstream {
                            origin: origin.clone(),
                            protected_paths: site.protected_paths.clone(),
                            protected_session_ttl_seconds,
                            user_headers: user_headers.clone(),
                            sessions: sessions(alias)?,
                        },
                    );
                }
            }
            let sessions = sessions(&host)?;
            upstreams.insert(
                host,
                HttpUpstream {
                    origin,
                    protected_paths: site.protected_paths,
                    protected_session_ttl_seconds,
                    user_headers,
                    sessions,
                },
            );
        } else {
            for host in &hosts {
                upstreams.insert(
                    host.clone(),
                    HttpUpstream {
                        origin: origin.clone(),
                        protected_paths: site.protected_paths.clone(),
                        protected_session_ttl_seconds,
                        user_headers: user_headers.clone(),
                        sessions: sessions(host)?,
                    },
                );
            }
        }
    }
    if let Some(gateway) = &forward {
        gateway.set_reverse_upstreams(reverse_upstreams);
    }
    let mut transport = HttpConnector::new();
    transport.enforce_http(false);
    transport.set_connect_timeout(Some(Duration::from_secs(5)));
    transport.set_nodelay(true);
    let connector = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(transport);
    let http_client = Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(config.limits.http_requests.min(4096))
        .http1_max_buf_size(32 * 1024)
        .http2_max_header_list_size(32 * 1024)
        .build(connector);
    let hostnames = hosts.iter().map(|host| host.host.clone()).collect();
    let connections = Capacity::new(
        config.limits.https_connections,
        config.limits.per_ip_percent,
    );
    Ok(Arc::new(App {
        auth: Arc::new(auth),
        origin: config.origin.origin().ascii_serialization(),
        canonical,
        hosts,
        hostnames,
        forwarding,
        http_forwarding,
        allow_unlisted_host,
        upstreams,
        http_client,
        tickets: Mutex::new(HashMap::new()),
        ui: Ui::new(&config.ui)?,
        approvals: approval::Approvals::new(config.limits.pending_challenges),
        remotes: remote::Remotes::new(
            config.limits.pending_challenges,
            config.limits.pending_per_ip,
        ),
        ticket_limit: config.limits.pending_challenges,
        forward: forward
            .map(|gateway| -> Result<_> {
                let http_sessions = if http_forwarding {
                    gateway
                        .scopes
                        .keys()
                        .map(|_| Sessions::new())
                        .collect::<Result<Vec<_>>>()?
                } else {
                    Vec::new()
                };
                Ok(ForwardAccess {
                    requests: gateway
                        .requests
                        .with_shares(config.limits.http_requests, config.limits.per_ip_percent),
                    endpoint: format!(
                        "{hostname}:{}",
                        gateway.tcp.public_port.unwrap_or(gateway.tcp.bind.port())
                    ),
                    gateway,
                    http_sessions,
                })
            })
            .transpose()?,
        tailscale: config
            .tailscale_ssh
            .map(|tailscale| {
                // With forwarding on, a client could reach this listener
                // through the proxy and appear as the gateway's own device.
                TailscaleSsh::new(
                    tailscale,
                    forwarding.then(|| config.https_bind.ip()),
                    config.limits.auth_workers,
                )
            })
            .transpose()?,
        session_ttl: config.session_ttl_seconds,
        user_ttls,
        auth_workers: Arc::new(Semaphore::new(config.limits.auth_workers)),
        http_requests: Capacity::new(config.limits.http_requests, config.limits.per_ip_percent),
        https_tunnels: connections.with_slots(config.limits.https_connections),
        connections,
    }))
}

impl App {
    /// The lifetimes `user_ttls` gives `user` in place of the gateway's own.
    fn user_ttl(&self, user: &User) -> UserTtl {
        self.user_ttls.get(user.as_deref())
    }

    /// The table of user lifetimes, if it is read from a file.
    pub(crate) fn user_ttls_file(&self) -> Option<UserTtls> {
        self.user_ttls.file().map(|_| self.user_ttls.clone())
    }

    /// How long an HTTP session approved by `user` lasts.
    fn session_ttl(&self, user: &User) -> u64 {
        self.user_ttl(user)
            .session_ttl_seconds
            .unwrap_or(self.session_ttl)
    }

    /// How long an mTLS certificate approved by `user` lasts.
    fn tcp_cert_ttl(&self, forward: &ForwardAccess, user: &User) -> u64 {
        self.user_ttl(user)
            .tcp_cert_ttl_seconds
            .unwrap_or(forward.gateway.tcp.cert_ttl_seconds)
    }

    /// The user header tables that are read from a file, each one once.
    pub(crate) fn user_header_files(&self) -> Vec<UserHeaders> {
        let mut files: Vec<UserHeaders> = Vec::new();
        for headers in self
            .upstreams
            .values()
            .filter_map(|site| site.user_headers.as_ref())
        {
            if headers.file().is_some() && !files.iter().any(|known| known.same_table(headers)) {
                files.push(headers.clone());
            }
        }
        files
    }
}

fn routes(state: Arc<App>) -> Router {
    let reserved = Router::new()
        .route("/login", get(page))
        .route("/auth.js", get(script))
        .route("/webauthn.js", get(webauthn_script))
        .route("/approval.js", get(approval::script))
        .route("/approval.css", get(approval::stylesheet))
        .route("/approval.html", get(approval::dialog))
        .route("/approval-popup", get(approval::popup))
        .route("/auth.css", get(styles))
        .route("/seal.png", get(seal))
        .route("/geist.woff2", get(font))
        .route("/api/auth/start", post(login_start))
        .route(approval::CHECK_PATH, post(approval::check))
        .route("/api/auth/finish", post(login_finish))
        .route("/api/auth/remote/start", post(remote::start))
        .route("/api/auth/remote/check", post(remote::check))
        .route("/api/auth/remote/status", post(remote::status))
        .route("/approve/{code}", get(remote::page))
        .route("/approve.js", get(remote::script))
        .route("/api/auth/tailscale/start", post(tailscale_start))
        .route("/api/auth/tailscale/finish", post(tailscale_finish))
        .route("/api/auth/tailscale/remote", post(tailscale_remote))
        .route("/complete", get(complete_login))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(DefaultBodyLimit::max(32 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), protect_auth));
    // Unlike `nest`, `nest_service` also routes `/_shomei/` here, so that the
    // upstream never answers a path under the prefix.
    Router::new()
        .nest_service(PREFIX, reserved.with_state(state.clone()))
        .fallback(reverse)
        .layer(middleware::from_fn_with_state(state.clone(), check_host))
        .with_state(state)
}

pub async fn serve(
    socket: TcpStream,
    peer: SocketAddr,
    tls: TlsAcceptor,
    app: Router,
    state: Arc<App>,
    handshakes: Capacity,
) {
    if socket.set_nodelay(true).is_err() {
        return;
    }
    let Some(stream) = accept_tls(socket, peer.ip(), &tls, &handshakes).await else {
        return;
    };
    let app = TowerToHyperService::new(app);
    let peer = peer.ip().to_canonical();
    let requests = Arc::new(AtomicU64::new(0));
    let started = requests.clone();
    let stalls = stall::Stalls::new();
    let tracker = stalls.clone();
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        started.fetch_add(1, Ordering::Relaxed);
        let in_flight = tracker.begin();
        request.extensions_mut().insert(Peer(peer));
        request.extensions_mut().insert(tracker.clone());
        let state = state.clone();
        let app = app.clone();
        let tls = tls.clone();
        let handshakes = handshakes.clone();
        let handled = async move {
            let origin_form = request.uri().authority().is_none();
            let authority = if origin_form {
                let mut hosts = request.headers().get_all(HOST).iter();
                let authority = hosts
                    .next()
                    .and_then(|host| host.to_str().ok())
                    .and_then(|host| host.parse::<Authority>().ok());
                if hosts.next().is_some() {
                    return Ok(StatusCode::MISDIRECTED_REQUEST.into_response());
                }
                authority
            } else {
                request.uri().authority().cloned()
            };
            if let Some(authority) = authority {
                let port = if request.method() == Method::CONNECT {
                    None
                } else if request.uri().scheme_str() == Some("http") {
                    Some(80)
                } else {
                    Some(443)
                };
                let Some(endpoint) = Endpoint::from_authority(&authority, port) else {
                    return Ok(StatusCode::BAD_REQUEST.into_response());
                };
                let forward = state.forward.as_ref().filter(|_| state.http_forwarding);
                if state.hosts.contains(&endpoint) {
                    if request.method() == Method::CONNECT && forward.is_some() {
                        if !crate::forward::valid_connect(&request) {
                            return Ok(StatusCode::BAD_REQUEST.into_response());
                        }
                        let Some(slot) = state.https_tunnels.try_acquire(Some(peer)) else {
                            return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
                        };
                        let tunnel = stall::Stalls::tunnel(&request);
                        let upgrade = hyper::upgrade::on(&mut request);
                        tokio::spawn(async move {
                            let _held = (slot, tunnel);
                            serve_reverse_tunnel(upgrade, tls, endpoint, app, peer, handshakes)
                                .await;
                        });
                        return Ok(StatusCode::OK.into_response());
                    }
                } else {
                    if state.forwarding && state.hostnames.contains(&endpoint.host) {
                        return Ok(StatusCode::MISDIRECTED_REQUEST.into_response());
                    }
                    if let Some(gateway) = forward {
                        if origin_form {
                            let Some(path) = request.uri().path_and_query().cloned() else {
                                return Ok(StatusCode::BAD_REQUEST.into_response());
                            };
                            let Ok(uri) = Uri::builder()
                                .scheme("http")
                                .authority(authority)
                                .path_and_query(path)
                                .build()
                            else {
                                return Ok(StatusCode::BAD_REQUEST.into_response());
                            };
                            *request.uri_mut() = uri;
                        }
                        return Ok(crate::forward::proxy_http(
                            request,
                            gateway.requests.clone(),
                            peer,
                            gateway.gateway.clone(),
                            state,
                        )
                        .await);
                    }
                }
            }
            app.call(request).await
        };
        async move { Ok::<_, Infallible>(in_flight.track(handled.await?)) }
    });
    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let io = TokioIo::new(stalls.watch_io(stream));
    if h2 {
        let builder = http2();
        let connection = builder.serve_connection(io, service);
        stall::watch(connection, &stalls, Some(&requests), |connection| {
            connection.graceful_shutdown()
        })
        .await;
    } else {
        let connection = crate::forward::http1()
            .serve_connection(io, service)
            .with_upgrades();
        stall::watch(connection, &stalls, None, |_| {}).await;
    }
}

fn http2() -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new()).http2_only();
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(64)
        .max_pending_accept_reset_streams(64)
        .max_header_list_size(32 * 1024)
        .max_send_buf_size(64 * 1024)
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10));
    builder
}

async fn serve_reverse_tunnel(
    upgrade: hyper::upgrade::OnUpgrade,
    tls: TlsAcceptor,
    host: Endpoint,
    app: TowerToHyperService<Router>,
    peer: IpAddr,
    handshakes: Capacity,
) {
    let Ok(Ok(socket)) = timeout(crate::HANDSHAKE_TIMEOUT, upgrade).await else {
        return;
    };
    let Some(stream) = accept_tls(TokioIo::new(socket), peer, &tls, &handshakes).await else {
        return;
    };
    let requests = Arc::new(AtomicU64::new(0));
    let started = requests.clone();
    let stalls = stall::Stalls::new();
    let tracker = stalls.clone();
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        started.fetch_add(1, Ordering::Relaxed);
        let in_flight = tracker.begin();
        let expected = host.clone();
        let app = app.clone();
        async move {
            let response = if reverse_endpoint(&request).as_ref() != Some(&expected)
                || request.method() == Method::CONNECT
            {
                StatusCode::MISDIRECTED_REQUEST.into_response()
            } else {
                request.extensions_mut().insert(Peer(peer));
                app.call(request).await?
            };
            Ok::<_, Infallible>(in_flight.track(response))
        }
    });
    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let io = TokioIo::new(stalls.watch_io(stream));
    if h2 {
        let builder = http2();
        let connection = builder.serve_connection(io, service);
        stall::watch(connection, &stalls, Some(&requests), |connection| {
            connection.graceful_shutdown()
        })
        .await;
    } else {
        let connection = crate::forward::http1().serve_connection(io, service);
        stall::watch(connection, &stalls, None, |_| {}).await;
    }
}

fn reverse_endpoint<B>(request: &hyper::Request<B>) -> Option<Endpoint> {
    let mut hosts = request.headers().get_all(HOST).iter();
    let host = hosts.next().map(HeaderValue::to_str).transpose().ok()?;
    if hosts.next().is_some() {
        return None;
    }
    let uri = request.uri();
    if uri
        .scheme_str()
        .is_some_and(|scheme| !matches!(scheme, "http" | "https"))
    {
        return None;
    }
    let default_port = Some(if uri.scheme_str() == Some("http") {
        80
    } else {
        443
    });
    if let Some(authority) = uri.authority() {
        Endpoint::from_authority(authority, default_port).filter(|endpoint| {
            host.is_none_or(|host| {
                Endpoint::parse(host, default_port).is_ok_and(|host| host == *endpoint)
            })
        })
    } else {
        host.and_then(|host| Endpoint::parse(host, default_port).ok())
    }
}

async fn check_host(State(app): State<Arc<App>>, mut request: Request, next: Next) -> Response {
    let Some(wire) = reverse_endpoint(&request) else {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    };
    let endpoint = if app.hosts.contains(&wire) {
        wire
    } else if app.allow_unlisted_host {
        if request.uri().path() == "/_shomei/login" {
            let path = request
                .uri()
                .path_and_query()
                .map_or("/", |path| path.as_str());
            return Redirect::to(&format!("{}{path}", app.origin)).into_response();
        }
        app.canonical.clone()
    } else {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    };
    if request.method() == Method::CONNECT {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    request.extensions_mut().insert(RequestHost(endpoint));
    next.run(request).await
}

async fn protect_auth(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let authorized_origin = if request.uri().path() == approval::CHECK_PATH {
        let host = request.extensions().get::<RequestHost>();
        reverse_endpoint(&request).is_some_and(|wire| {
            host.is_some_and(|host| {
                host.0 == wire && approval::same_origin_browser(request.headers(), &wire, true)
            })
        })
    } else {
        let read = matches!(*request.method(), Method::GET | Method::HEAD);
        let wire = reverse_endpoint(&request);
        let read_origin = read
            .then(|| wire.as_ref().map(approval::site_origin))
            .flatten();
        let expected_origin = read_origin.as_deref().unwrap_or(&app.origin);
        let mut origins = request.headers().get_all(ORIGIN).iter();
        let wrong_origin = origins
            .next()
            .is_some_and(|origin| origin.as_bytes() != expected_origin.as_bytes())
            || origins.next().is_some();
        let alias_write = !read && wire.as_ref() != Some(&app.canonical);
        !wrong_origin && !alias_write
    };
    // A service worker registered from one of these scripts would control the
    // sign-in and approval pages. A page cannot drop this header.
    let mut response = if request.headers().contains_key("service-worker") {
        ApiError(
            StatusCode::FORBIDDEN,
            "service workers are not allowed on the gateway origin",
        )
        .into_response()
    } else if !authorized_origin {
        ApiError(StatusCode::FORBIDDEN, "origin mismatch").into_response()
    } else {
        timeout(Duration::from_secs(10), next.run(request))
            .await
            .unwrap_or_else(|_| {
                ApiError(StatusCode::REQUEST_TIMEOUT, "request timed out").into_response()
            })
    };
    let headers = response.headers_mut();
    if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, NO_STORE);
    }
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    ));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

#[derive(Default, Deserialize)]
struct BrowserQuery {
    app: Option<String>,
    next: Option<String>,
    state: Option<String>,
}

/// Holds a secret that ties a sign-in to the browser that began it, on the
/// site's own host. A port suffix keeps sites on one hostname apart.
const LOGIN_COOKIE: &str = "__Host-shomei-login";

impl App {
    /// Sends a browser to the login page for the site at `host`. Only this
    /// browser holds the cookie whose hash the page carries as its state, so
    /// only it can complete the sign-in.
    fn browser_login(&self, host: &Endpoint, next: Option<&str>) -> Response {
        let Ok(secret) = ring::rand::generate::<[u8; 32]>(&SystemRandom::new()) else {
            return ApiError::internal("random generation failed").into_response();
        };
        let secret = URL_SAFE_NO_PAD.encode(secret.expose());
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("app", &host.to_string());
        if let Some(next) = next {
            query.append_pair("next", next);
        }
        query.append_pair("state", &login_state(&secret));
        let cookie = format!(
            "{LOGIN_COOKIE}-{}={secret}; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Lax",
            host.port
        );
        let login = format!("{}{PREFIX}/login?{}", self.origin, query.finish());
        ([(SET_COOKIE, cookie)], Redirect::to(&login)).into_response()
    }
}

fn login_state(secret: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, secret.as_bytes()))
}

/// The state that the request's login cookie for `host` proves, if it
/// carries exactly one.
fn login_proof(headers: &HeaderMap, host: &Endpoint) -> Option<String> {
    let name = format!("{LOGIN_COOKIE}-{}", host.port);
    let mut secrets = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key.trim() == name).then_some(value)
        });
    let secret = secrets.next()?;
    secrets.next().is_none().then(|| login_state(secret))
}

async fn page(
    State(app): State<Arc<App>>,
    Extension(RequestHost(host)): Extension<RequestHost>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.unwrap_or_default();
    let param = |name: &str| {
        url::form_urlencoded::parse(query.as_bytes())
            .find_map(|(key, value)| (key == name).then_some(value))
    };
    if host != app.canonical {
        if !app.upstreams.contains_key(&host) {
            return StatusCode::NOT_FOUND.into_response();
        }
        return app.browser_login(&host, param("next").as_deref());
    }
    // A link to sign in to a site goes round through that site, which gives
    // the browser its cookie and comes back with the state. The origin signs
    // in to its own site without a ticket, so a link that names it comes back
    // without `app`. Neither can loop.
    if param("state").is_none()
        && let Some(site) = param("app").and_then(|site| Endpoint::parse(&site, Some(443)).ok())
        && app.upstreams.contains_key(&site)
    {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        if let Some(next) = param("next") {
            query.append_pair("next", &next);
        }
        let login = format!(
            "{}{PREFIX}/login?{}",
            approval::site_origin(&site),
            query.finish()
        );
        return Redirect::to(&login).into_response();
    }
    Html(app.ui.auth_html.clone()).into_response()
}

fn safe_return_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(['\\', '#'])
        && path.len() <= 4096
        && !path.starts_with(PREFIX)
        && path.bytes().all(|byte| byte.is_ascii_graphic())
}

async fn complete_login(
    State(app): State<Arc<App>>,
    Extension(RequestHost(host)): Extension<RequestHost>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let key = url::form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes())
        .find_map(|(name, value)| {
            if name == "ticket" {
                value.parse::<Uuid>().ok()
            } else {
                None
            }
        })
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid login ticket"))?;
    let proof = login_proof(&headers, &host);
    let (ticket, cookie) = {
        let mut tickets = app.tickets.lock().map_err(ApiError::internal)?;
        // A ticket presented by another browser stays for the one that began
        // the sign-in.
        let ticket = tickets
            .get(&key)
            .filter(|ticket| {
                ticket.host == host
                    && ticket.deadline > Instant::now()
                    && proof.as_ref().is_some_and(|proof| {
                        aws_lc_rs::constant_time::verify_slices_are_equal(
                            proof.as_bytes(),
                            ticket.state.as_bytes(),
                        )
                        .is_ok()
                    })
            })
            .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid login ticket"))?;
        check_generation(&app, ticket.generation)?;
        let site = app
            .upstreams
            .get(&host)
            .ok_or(ApiError(StatusCode::NOT_FOUND, "unknown HTTP upstream"))?;
        let (cookie, _) = site
            .sessions
            .issue(
                ticket.generation,
                ticket.user.as_deref(),
                app.session_ttl(&ticket.user),
            )
            .map_err(ApiError::internal)?;
        let ticket = tickets.remove(&key).expect("ticket held under lock");
        (ticket, cookie)
    };
    let used = format!(
        "{LOGIN_COOKIE}-{}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
        host.port
    );
    let used = HeaderValue::from_str(&used).map_err(ApiError::internal)?;
    Ok((
        AppendHeaders([(SET_COOKIE, cookie), (SET_COOKIE, used)]),
        Redirect::to(&ticket.next),
    )
        .into_response())
}

const REVALIDATE: &str = "no-cache";
const KEEP_FOR_A_DAY: &str = "max-age=86400";

pub(crate) fn asset(
    ui: &Ui,
    request: &HeaderMap,
    content_type: &'static str,
    cache: &'static str,
    body: Bytes,
) -> Response {
    let tag = &ui.tag;
    let current = request
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|candidate| candidate.trim().trim_start_matches("W/").as_bytes() == tag.as_bytes());
    let validators = [
        (CACHE_CONTROL, HeaderValue::from_static(cache)),
        (ETAG, tag.clone()),
    ];
    if current {
        return (StatusCode::NOT_MODIFIED, validators).into_response();
    }
    (
        validators,
        [(CONTENT_TYPE, HeaderValue::from_static(content_type))],
        body,
    )
        .into_response()
}

async fn script(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    asset(
        &app.ui,
        &headers,
        "text/javascript; charset=utf-8",
        REVALIDATE,
        Bytes::from_static(include_bytes!("../../../assets/auth.js")),
    )
}

async fn webauthn_script(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    asset(
        &app.ui,
        &headers,
        "text/javascript; charset=utf-8",
        REVALIDATE,
        Bytes::from_static(include_bytes!("../../../assets/webauthn.js")),
    )
}

async fn styles(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    asset(
        &app.ui,
        &headers,
        "text/css; charset=utf-8",
        REVALIDATE,
        app.ui.auth_css.clone(),
    )
}

async fn seal(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    asset(
        &app.ui,
        &headers,
        "image/png",
        REVALIDATE,
        app.ui.logo.clone(),
    )
}

async fn font(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    asset(
        &app.ui,
        &headers,
        "font/woff2",
        KEEP_FOR_A_DAY,
        Bytes::from_static(include_bytes!("../../../assets/geist.woff2")),
    )
}

async fn auth_work<T: Send + 'static>(
    app: Arc<App>,
    operation: impl FnOnce(&App) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    let permit = app.auth_workers.clone().try_acquire_owned().map_err(|_| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "authentication service busy",
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation(&app)
    })
    .await
    .map_err(ApiError::internal)?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginStart {
    client_csr_pem: Option<String>,
    tcp_target: Option<String>,
    #[serde(default)]
    forward: bool,
    forward_scope: Option<String>,
    http_destination: Option<url::Url>,
    http_method: Option<String>,
    tcp_destination: Option<String>,
    browser_login: Option<BrowserQuery>,
    browser_approval: Option<approval::Start>,
    remote_approval: Option<String>,
    /// The enrolled key that asks, as its credential ID. The challenge then
    /// lists that key and the others of its user, not every enrolled key.
    credential: Option<String>,
    /// The user who asks, for a browser that cannot say which key it holds.
    /// The challenge then lists that user's keys. `credential` wins over it.
    user: Option<String>,
}

/// The key a command line says it holds. One that is not enrolled matches no
/// key, so the challenge is refused as for an empty allowlist.
fn asking_key(credential: Option<String>) -> Option<CredentialID> {
    credential.map(|id| URL_SAFE_NO_PAD.decode(id).unwrap_or_default())
}

const REMOTE_ORIGIN: ApiError = ApiError(
    StatusCode::FORBIDDEN,
    "a sign-in is approved on the gateway's own page",
);

const CLI_ONLY: ApiError = ApiError(
    StatusCode::FORBIDDEN,
    "this approval is only available to the command line",
);

/// A page on the gateway origin can start a challenge, and the key prompt does
/// not show which grant it carries, so grants that leave the browser are for
/// the CLI only. A browser always sends one of these headers with a POST.
fn from_browser(headers: &HeaderMap) -> bool {
    headers.contains_key(ORIGIN)
        || headers
            .keys()
            .any(|name| name.as_str().starts_with("sec-fetch-"))
}

/// The grant for `url` at a reverse site, bound to one request when `method`
/// is given. `None` when the host is not a reverse site.
fn reverse_grant(
    app: &App,
    url: &url::Url,
    method: Option<String>,
) -> Result<Option<Grant>, ApiError> {
    let host = Endpoint::parse(
        &url[url::Position::BeforeHost..url::Position::AfterPort],
        url.port_or_known_default(),
    )
    .ok()
    .filter(|_| {
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
    })
    .ok_or(ApiError(
        StatusCode::BAD_REQUEST,
        "invalid HTTP destination",
    ))?;
    let bound = method
        .map(|method| {
            let method = method.parse::<Method>().ok()?;
            let target = url[url::Position::BeforePath..url::Position::AfterQuery]
                .parse()
                .ok()?;
            (method != Method::CONNECT).then_some((method, target))
        })
        .map(|bound| bound.ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid HTTP method")))
        .transpose()?;
    if app.upstreams.contains_key(&host) || app.allow_unlisted_host {
        let host = if app.upstreams.contains_key(&host) {
            host
        } else {
            app.canonical.clone()
        };
        return Ok(Some(match bound {
            Some((method, target)) => Grant::HttpRequest {
                host,
                method,
                target,
            },
            None => Grant::HttpHost(host),
        }));
    }
    if bound.is_some() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "a method can only bind a reverse HTTP request",
        ));
    }
    if app.hostnames.contains(&host.host) {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "HTTP upstream is not configured for that authority",
        ));
    }
    Ok(None)
}

async fn login_start(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    Json(mut body): Json<LoginStart>,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(code) = &body.remote_approval {
        remote::slow_unknown(app.remotes.awaiting(code)).await?;
    }
    auth_work(app, move |app| {
        let peer = peer.challenge_key();
        app.auth.check_challenge_capacity(peer)?;
        let destinations = [
            body.browser_login.is_some(),
            body.browser_approval.is_some(),
            body.remote_approval.is_some(),
            body.http_destination.is_some(),
            body.tcp_destination.is_some(),
            body.tcp_target.is_some(),
        ]
        .into_iter()
        .filter(|selected| *selected)
        .count();
        if destinations > 1
            || (body.client_csr_pem.is_some()
                && (body.browser_login.is_some()
                    || body.browser_approval.is_some()
                    || body.remote_approval.is_some()
                    || body.http_destination.is_some()))
            || (body.tcp_destination.is_some() && body.client_csr_pem.is_none())
        {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "invalid approval destination or client CSR",
            ));
        }
        if from_browser(&headers)
            && (body.client_csr_pem.is_some()
                || body.forward
                || body.forward_scope.is_some()
                || body.http_destination.is_some()
                || body.tcp_destination.is_some()
                || body.tcp_target.is_some())
        {
            return Err(CLI_ONLY);
        }
        let holder = asking_key(body.credential.take());
        let user = body.user.take();
        let asking = holder
            .as_ref()
            .map(Asking::Key)
            .or(user.as_deref().map(Asking::User));
        if let Some(code) = body.remote_approval.take() {
            if !approval::same_origin_browser(&headers, &app.canonical, true) {
                return Err(REMOTE_ORIGIN);
            }
            let key = app.remotes.awaiting(&code)?;
            return Ok(Json(app.auth.start_login_with(
                Grant::Remote(code),
                peer,
                Some(&key),
            )?));
        }
        if let Some(browser) = body.browser_approval.take() {
            if !approval::same_origin_browser(&headers, &app.canonical, true) {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    "browser approval requires the gateway origin",
                ));
            }
            let intent = approval::intent(app, browser)?;
            let reuse = intent.reuse();
            let challenge =
                app.auth
                    .start_login_for(Grant::BrowserApproval(intent), peer, asking)?;
            return Ok(Json(challenge.with_reuse(reuse)));
        }
        if let Some(browser) = body.browser_login.take() {
            let host = match browser.app {
                Some(host) => Endpoint::parse(&host, Some(443)).ok(),
                None => Some(app.canonical.clone()),
            }
            .filter(|host| app.upstreams.contains_key(host))
            .ok_or(ApiError(
                StatusCode::FORBIDDEN,
                "HTTP upstream is not configured",
            ))?;
            let next = browser
                .next
                .filter(|next| safe_return_path(next))
                .unwrap_or_else(|| "/".into());
            let state = browser
                .state
                .filter(|state| {
                    URL_SAFE_NO_PAD
                        .decode(state)
                        .is_ok_and(|hash| hash.len() == 32)
                })
                .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid sign-in state"))?;
            return Ok(Json(app.auth.start_login_for(
                Grant::BrowserLogin { host, next, state },
                peer,
                asking,
            )?));
        }
        if let Some(url) = body.http_destination.take() {
            match reverse_grant(app, &url, body.http_method.take())? {
                Some(grant) => {
                    return Ok(Json(app.auth.start_login_for(grant, peer, asking)?));
                }
                None => body.forward = true,
            }
        }
        if body.http_method.is_some() {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "a method requires an HTTP destination",
            ));
        }
        if let Some(target) = body.tcp_destination.take() {
            let endpoint = Endpoint::parse(&target, None)
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid TCP destination"))?;
            if let Some(scope) = app
                .forward
                .as_ref()
                .and_then(|forward| forward.gateway.tcp_id(&endpoint))
            {
                let key = body
                    .client_csr_pem
                    .as_deref()
                    .and_then(|csr| csr_key(csr).ok())
                    .ok_or(ApiError(
                        StatusCode::BAD_REQUEST,
                        "invalid ML-DSA-65 mTLS CSR",
                    ))?;
                return Ok(Json(app.auth.start_login_for(
                    Grant::Forward { key, scope },
                    peer,
                    asking,
                )?));
            }
            if endpoint.port == 22
                && app
                    .forward
                    .as_ref()
                    .and_then(|forward| forward.gateway.tcp.ssh_host.as_deref())
                    .is_some_and(|host| host.eq_ignore_ascii_case(&endpoint.host))
            {
                body.tcp_target = Some(endpoint.host);
            } else {
                body.forward = true;
            }
        }
        if body.forward || body.forward_scope.is_some() {
            let forward = app
                .forward
                .as_ref()
                .filter(|_| app.forwarding)
                .ok_or(ApiError(
                    StatusCode::BAD_REQUEST,
                    "forward proxy is disabled",
                ))?;
            let scope = match body.forward_scope {
                Some(scope) => forward.gateway.scope_id(&scope).ok_or(ApiError(
                    StatusCode::FORBIDDEN,
                    "forward proxy scope is not configured",
                ))?,
                None if forward.gateway.scopes.len() == 1 => 0,
                None if forward.gateway.scopes.is_empty() => {
                    return Err(ApiError(
                        StatusCode::FORBIDDEN,
                        "no forward scope configured",
                    ));
                }
                None => {
                    return Err(ApiError(
                        StatusCode::BAD_REQUEST,
                        "multiple forward scopes configured, specify --scope",
                    ));
                }
            };
            if body.tcp_target.is_some() {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "forward scope cannot include a TCP target",
                ));
            }
            let grant = if let Some(csr) = body.client_csr_pem {
                let key = csr_key(&csr)
                    .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid ML-DSA-65 mTLS CSR"))?;
                Grant::Forward { key, scope }
            } else if forward.http_sessions.get(scope).is_some() {
                Grant::ForwardHttp { scope }
            } else {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "HTTP forward proxy is disabled",
                ));
            };
            return Ok(Json(app.auth.start_login_for(grant, peer, asking)?));
        }
        let grant =
            match body.client_csr_pem {
                Some(csr) => {
                    let forward = app
                        .forward
                        .as_ref()
                        .filter(|forward| forward.gateway.tcp.upstream.is_some())
                        .ok_or(ApiError(StatusCode::BAD_REQUEST, "TCP relay is disabled"))?;
                    if let Some(host) = body.tcp_target
                        && !forward
                            .gateway
                            .tcp
                            .ssh_host
                            .as_deref()
                            .is_some_and(|allowed| allowed.eq_ignore_ascii_case(&host))
                    {
                        return Err(ApiError(
                            StatusCode::FORBIDDEN,
                            "SSH host is not allowed by this proxy",
                        ));
                    }
                    Grant::Tcp(csr_key(&csr).map_err(|_| {
                        ApiError(StatusCode::BAD_REQUEST, "invalid ML-DSA-65 mTLS CSR")
                    })?)
                }
                None if body.tcp_target.is_some() => {
                    return Err(ApiError(
                        StatusCode::BAD_REQUEST,
                        "TCP target requires a client CSR",
                    ));
                }
                None if !app.upstreams.contains_key(&app.canonical) => {
                    return Err(ApiError(StatusCode::BAD_REQUEST, "HTTP relay is disabled"));
                }
                None => Grant::Http,
            };
        Ok(Json(app.auth.start_login_for(grant, peer, asking)?))
    })
    .await
}

async fn login_finish(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<SignedChallenge<PublicKeyCredential>>,
) -> Result<Response, ApiError> {
    auth_work(app, move |app| {
        let (grant, generation, user) = app.auth.finish_login(body)?;
        check_generation(app, generation)?;
        match grant {
            Grant::Http => {
                let session = &app
                    .upstreams
                    .get(&app.canonical)
                    .ok_or_else(|| ApiError::internal("missing HTTP upstream"))?
                    .sessions;
                let (cookie, expires_at) = session
                    .issue(generation, user.as_deref(), app.session_ttl(&user))
                    .map_err(ApiError::internal)?;
                Ok((
                    [(SET_COOKIE, cookie)],
                    Json(serde_json::json!({ "expires_at": expires_at })),
                )
                    .into_response())
            }
            Grant::HttpHost(_) | Grant::HttpRequest { .. } => Err(ApiError(
                StatusCode::BAD_REQUEST,
                "use the assertion on the selected reverse HTTP upstream",
            )),
            Grant::BrowserApproval(intent) => {
                if !approval::same_origin_browser(&headers, &app.canonical, true) {
                    return Err(ApiError(
                        StatusCode::FORBIDDEN,
                        "browser approval requires the gateway origin",
                    ));
                }
                app.approvals.issue(intent, generation, user)
            }
            Grant::Remote(code) => {
                if !approval::same_origin_browser(&headers, &app.canonical, true) {
                    return Err(REMOTE_ORIGIN);
                }
                app.remotes.approve(&code, generation, user)?;
                Ok(Json(serde_json::json!({ "approved": true })).into_response())
            }
            Grant::BrowserLogin { host, next, state } => {
                let key = Uuid::new_v4();
                let mut tickets = app.tickets.lock().map_err(ApiError::internal)?;
                let now = Instant::now();
                tickets.retain(|_, ticket| ticket.deadline > now);
                if tickets.len() >= app.ticket_limit {
                    return Err(ApiError(
                        StatusCode::TOO_MANY_REQUESTS,
                        "too many browser approvals",
                    ));
                }
                let redirect = format!("https://{host}{PREFIX}/complete?ticket={key}");
                tickets.insert(
                    key,
                    LoginTicket {
                        host,
                        next,
                        state,
                        generation,
                        user,
                        deadline: now + Duration::from_secs(30),
                    },
                );
                Ok(Json(serde_json::json!({ "redirect": redirect })).into_response())
            }
            Grant::Tcp(key) => {
                if from_browser(&headers) {
                    return Err(CLI_ONLY);
                }
                let forward = app
                    .forward
                    .as_ref()
                    .ok_or_else(|| ApiError::internal("missing TCP issuer"))?;
                let certificate = forward
                    .gateway
                    .issuer
                    .issue(
                        &key,
                        app.tcp_cert_ttl(forward, &user),
                        generation,
                        crate::forward::FIXED_TCP_GRANT,
                    )
                    .map_err(ApiError::internal)?;
                Ok(Json(serde_json::json!({
                    "certificate_pem": certificate.certificate_pem,
                    "expires_at": certificate.expires_at,
                    "tcp_endpoint": forward.endpoint,
                }))
                .into_response())
            }
            Grant::Tailscale(_) => Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "wrong approval endpoint",
            )),
            Grant::Forward { key, scope } => {
                if from_browser(&headers) {
                    return Err(CLI_ONLY);
                }
                let forward = app
                    .forward
                    .as_ref()
                    .ok_or_else(|| ApiError::internal("missing forward issuer"))?;
                let certificate = forward
                    .gateway
                    .issuer
                    .issue(&key, app.tcp_cert_ttl(forward, &user), generation, scope)
                    .map_err(ApiError::internal)?;
                Ok(Json(serde_json::json!({
                    "certificate_pem": certificate.certificate_pem,
                    "expires_at": certificate.expires_at,
                    "forward_endpoint": forward.endpoint,
                }))
                .into_response())
            }
            Grant::ForwardHttp { scope } => {
                if from_browser(&headers) {
                    return Err(CLI_ONLY);
                }
                let forward = app
                    .forward
                    .as_ref()
                    .ok_or_else(|| ApiError::internal("missing forward proxy"))?;
                let name = forward
                    .gateway
                    .scope_name(scope)
                    .ok_or_else(|| ApiError::internal("missing forward scope"))?;
                let sessions = forward
                    .http_sessions
                    .get(scope)
                    .ok_or_else(|| ApiError::internal("missing forward sessions"))?;
                let (token, expires_at) = sessions
                    .issue_token(generation, None, app.session_ttl(&user))
                    .map_err(ApiError::internal)?;
                Ok(Json(serde_json::json!({
                    "proxy_session": format!("{name}.{token}"),
                    "expires_at": expires_at,
                }))
                .into_response())
            }
        }
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TailscaleStart {
    /// The host the caller means to reach. The approval is for the device,
    /// so a caller that names no host is asking for the same thing.
    target: Option<String>,
    /// The enrolled key that asks, as in a sign-in.
    credential: Option<String>,
}

/// The tailnet device at `peer`, if tailscaled knows it as a person's own.
async fn tailscale_device(
    tailscale: &TailscaleSsh,
    peer: IpAddr,
) -> Result<crate::tailscale::Device, ApiError> {
    tailscale
        .device(peer)
        .await
        .map_err(ApiError::internal)?
        .ok_or(TAILSCALE_PEER_REQUIRED)
}

/// The device that asks for Tailscale SSH from `peer`, once the gateway
/// allows the target it names.
async fn tailscale_caller(
    app: &App,
    peer: IpAddr,
    request: &TailscaleStart,
) -> Result<crate::tailscale::Device, ApiError> {
    let tailscale = app.tailscale.as_ref().ok_or(TAILSCALE_DISABLED)?;
    let without_dot = |name: &str| name.strip_suffix('.').unwrap_or(name).to_owned();
    let allowed = match (&request.target, &tailscale.target) {
        (Some(asked), _) if !crate::config::is_tailscale_target(asked) => false,
        (Some(asked), Some(only)) => without_dot(only).eq_ignore_ascii_case(&without_dot(asked)),
        (None, Some(_)) => false,
        (_, None) => true,
    };
    if !allowed {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Tailscale SSH target is not allowed",
        ));
    }
    if !tailscale.accepts_peer(peer) {
        return Err(TAILSCALE_PEER_REQUIRED);
    }
    let _permit = tailscale
        .requests
        .try_acquire()
        .map_err(|_| TAILSCALE_BUSY)?;
    tailscale_device(tailscale, peer).await
}

async fn tailscale_start(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    Json(mut body): Json<TailscaleStart>,
) -> Result<impl IntoResponse, ApiError> {
    let device = tailscale_caller(&app, peer.0, &body).await?;
    let holder = asking_key(body.credential.take());
    let challenge = auth_work(app.clone(), move |app| {
        app.auth.check_challenge_capacity(peer.0)?;
        app.auth
            .start_login_with(Grant::Tailscale(device), peer.0, holder.as_ref())
    })
    .await?;
    Ok(Json(challenge))
}

const TAILSCALE_OTHER_DEVICE: ApiError = ApiError(
    StatusCode::UNAUTHORIZED,
    "approval must match the requesting Tailscale device",
);

async fn tailscale_finish(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    Json(signed): Json<SignedChallenge<PublicKeyCredential>>,
) -> Result<impl IntoResponse, ApiError> {
    tailscale_approve(&app, peer.0, move |app| app.auth.finish_login(signed)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TailscaleRemote {
    token: String,
}

/// Spends an approval given on another device. The device that asked for it
/// has to be the one that collects it, since it is the one approved.
async fn tailscale_remote(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    Json(body): Json<TailscaleRemote>,
) -> Result<impl IntoResponse, ApiError> {
    if from_browser(&headers) {
        return Err(CLI_ONLY);
    }
    tailscale_approve(&app, peer.0, move |app| app.remotes.take(&body.token)).await
}

const TAILSCALE_OTHER_USER: ApiError = ApiError(
    StatusCode::FORBIDDEN,
    "the YubiKey's user in the allowlist is not the owner of this Tailscale device",
);

/// Sets the posture attribute on the device at `peer` when `approval` yields
/// a grant for that device from a key of the device's owner.
async fn tailscale_approve(
    app: &Arc<App>,
    peer: IpAddr,
    approval: impl FnOnce(&App) -> Result<(Grant, u64, User), ApiError> + Send + 'static,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tailscale = app.tailscale.as_ref().ok_or(TAILSCALE_DISABLED)?;
    if !tailscale.accepts_peer(peer) {
        return Err(TAILSCALE_PEER_REQUIRED);
    }
    let _permit = tailscale
        .requests
        .try_acquire()
        .map_err(|_| TAILSCALE_BUSY)?;
    let device = tailscale_device(tailscale, peer).await?;
    let (generation, device, ttl) = auth_work(app.clone(), move |app| {
        let (grant, generation, user) = approval(app)?;
        if !matches!(grant, Grant::Tailscale(approved) if approved == device) {
            return Err(TAILSCALE_OTHER_DEVICE);
        }
        // People approve their own devices: the key's user in the allowlist
        // is the login the device's owner has on the tailnet.
        if !user.as_deref().is_some_and(|user| device.owned_by(user)) {
            return Err(TAILSCALE_OTHER_USER);
        }
        let ttl = app.user_ttl(&user).tailscale_ssh_ttl_seconds;
        Ok((generation, device, ttl))
    })
    .await?;
    let authorization = tailscale
        .authorization()
        .await
        .map_err(tailscale_api_error)?;
    check_generation(app, generation)?;
    let expires_at = tailscale
        .approve(&device, authorization, ttl)
        .await
        .map_err(tailscale_api_error)?;
    Ok(Json(serde_json::json!({ "expires_at": expires_at })))
}

const TAILSCALE_DISABLED: ApiError = ApiError(StatusCode::NOT_FOUND, "Tailscale SSH is disabled");
const TAILSCALE_BUSY: ApiError =
    ApiError(StatusCode::SERVICE_UNAVAILABLE, "Tailscale approvals busy");
const TAILSCALE_PEER_REQUIRED: ApiError = ApiError(
    StatusCode::FORBIDDEN,
    "a user-owned Tailscale device is required",
);
const TAILSCALE_API_TIMEOUT: ApiError = ApiError(
    StatusCode::GATEWAY_TIMEOUT,
    "Tailscale API timed out; the approval may or may not have taken effect, so retry",
);

const TAILSCALE_API_REFUSED: ApiError = ApiError(
    StatusCode::BAD_GATEWAY,
    "Tailscale API did not accept the approval, so approve again",
);

fn tailscale_api_error(error: anyhow::Error) -> ApiError {
    if error.is::<tokio::time::error::Elapsed>() {
        eprintln!("Tailscale API request timed out");
        return TAILSCALE_API_TIMEOUT;
    }
    let refused = error.is::<crate::tailscale::Refused>();
    let internal = ApiError::internal(error);
    if refused {
        TAILSCALE_API_REFUSED
    } else {
        internal
    }
}

fn check_generation(app: &App, generation: u64) -> Result<(), ApiError> {
    if app.auth.generation() == generation {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "YubiKey permissions changed",
        ))
    }
}

/// A key's signature, or the token of an approval given on another device.
enum Approval {
    Signed(Box<SignedChallenge<PublicKeyCredential>>),
    Remote(String),
}

fn signed_header(headers: &HeaderMap) -> Result<Option<Approval>, ApiError> {
    let entries = headers.get_all(AUTHORIZATION);
    for value in entries.iter().filter_map(|value| value.to_str().ok()) {
        let (scheme, token) = value.split_once(' ').unwrap_or((value, ""));
        if scheme.eq_ignore_ascii_case("shomei") {
            if entries.iter().count() != 1 {
                return Err(ApiError(
                    StatusCode::UNAUTHORIZED,
                    "invalid Shomei authorization",
                ));
            }
            // A signature is base64url, which has no dot.
            if token.contains('.') && token.len() <= 256 {
                return Ok(Some(Approval::Remote(token.to_owned())));
            }
            return decode_assertion(token).map(|signed| Some(Approval::Signed(Box::new(signed))));
        }
    }
    Ok(None)
}

fn decode_assertion(token: &str) -> Result<SignedChallenge<PublicKeyCredential>, ApiError> {
    let invalid = || ApiError(StatusCode::UNAUTHORIZED, "invalid Shomei authorization");
    if token.is_empty() || token.len() > 8192 {
        return Err(invalid());
    }
    let body = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
    serde_json::from_slice(&body).map_err(|_| invalid())
}

pub(crate) async fn approve_forward_http(
    app: Arc<App>,
    headers: &HeaderMap,
) -> Result<(usize, u64, Duration), StatusCode> {
    let required = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
    let mut values = headers.get_all(PROXY_AUTHORIZATION).iter();
    let (scheme, token) = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .ok_or(required)?;
    if values.next().is_some() {
        return Err(required);
    }
    let forward = app.forward.as_ref().ok_or(required)?;
    if scheme.eq_ignore_ascii_case("shomei-session") {
        let (name, token) = token.split_once('.').ok_or(required)?;
        let scope = forward.gateway.scope_id(name).ok_or(required)?;
        let generation = app.auth.generation();
        let remaining = forward
            .http_sessions
            .get(scope)
            .and_then(|sessions| sessions.remaining(token, generation))
            .ok_or(required)?;
        return Ok((scope, generation, Duration::from_secs(remaining)));
    }
    if !scheme.eq_ignore_ascii_case("shomei") {
        return Err(required);
    }
    let signed = decode_assertion(token).map_err(|_| required)?;
    auth_work(app, move |app| {
        let (grant, generation, user) = app.auth.finish_login(signed)?;
        let Grant::ForwardHttp { scope } = grant else {
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "HTTP forward approval required",
            ));
        };
        check_generation(app, generation)?;
        Ok((
            scope,
            generation,
            Duration::from_secs(app.session_ttl(&user)),
        ))
    })
    .await
    .map_err(|error| {
        if error.0 == StatusCode::UNAUTHORIZED {
            required
        } else {
            error.0
        }
    })
}

async fn reverse(
    State(app): State<Arc<App>>,
    Extension(RequestHost(host)): Extension<RequestHost>,
    mut request: Request,
) -> Response {
    let Some(upstream) = app.upstreams.get(&host) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if request.method() == Method::CONNECT || request.headers().contains_key(UPGRADE) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    // A service worker from the upstream would control the sign-in and approval
    // pages on this origin, for every app. A page cannot drop this header.
    if host == app.canonical && request.headers().contains_key("service-worker") {
        return ApiError(
            StatusCode::FORBIDDEN,
            "service workers are not allowed on the gateway origin",
        )
        .into_response();
    }
    let signed = match signed_header(request.headers()) {
        Ok(signed) => signed,
        Err(error) => return error.into_response(),
    };
    let approval_policy = approval::policy(upstream, request.uri().path());
    let public = upstream.protected_paths.is_some() && approval_policy.is_none();
    // Whoever approved this request, once a session, an approval or an
    // assertion has shown it.
    let mut user: User = None;
    if signed.is_none()
        && let Some(policy) = approval_policy
    {
        match approval::authorize(&app, &host, &request, policy) {
            Ok(Some(approver)) => user = approver,
            Err(error) => return error.into_response(),
            Ok(None) => {
                let mut response = ApiError(
                    StatusCode::UNAUTHORIZED,
                    "a fresh YubiKey approval is required",
                )
                .into_response();
                response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
                return response;
            }
        }
    }
    let session_user = if upstream.protected_paths.is_none() && signed.is_none() {
        upstream
            .sessions
            .verify(request.headers(), app.auth.generation())
    } else {
        Some(None)
    };
    if let Some(session_user) = session_user {
        user = user.or(session_user);
    } else {
        let mut response = if wants_login(&request) {
            let target = request
                .uri()
                .path_and_query()
                .map_or("/", |value| value.as_str());
            if host == app.canonical {
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("next", target)
                    .finish();
                Redirect::to(&format!("{PREFIX}/login?{query}")).into_response()
            } else {
                app.browser_login(&host, Some(target))
            }
        } else {
            ApiError(StatusCode::UNAUTHORIZED, "YubiKey sign-in required").into_response()
        };
        response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
        return response;
    }
    if strip_hop_headers(request.headers_mut()).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let client = request.extensions().get::<Peer>().map(|peer| peer.0);
    let Some(permit) = app.http_requests.try_acquire(client) else {
        return ApiError(StatusCode::SERVICE_UNAVAILABLE, "HTTP relay busy").into_response();
    };
    let session = if let Some(signed) = signed {
        let approved_host = host.clone();
        let sent = (
            request.method().clone(),
            request.uri().path_and_query().cloned(),
        );
        let result = auth_work(app.clone(), move |app| {
            let (grant, generation, user) = match signed {
                Approval::Signed(signed) => app.auth.finish_login(*signed)?,
                Approval::Remote(token) => app.remotes.take(&token)?,
            };
            // An assertion bound to one request buys neither another request
            // nor a session.
            let accepted = match grant {
                Grant::Http => (approved_host == app.canonical).then_some(false),
                Grant::HttpHost(host) => (host == approved_host).then_some(false),
                Grant::HttpRequest {
                    host,
                    method,
                    target,
                } => (host == approved_host && (method, Some(target)) == sent).then_some(true),
                _ => None,
            };
            let bound = accepted.ok_or(ApiError(
                StatusCode::UNAUTHORIZED,
                "HTTP authorization required",
            ))?;
            Ok((generation, bound, user))
        })
        .await;
        match result {
            Ok((generation, bound, signer)) => {
                if let Err(error) = check_generation(&app, generation) {
                    return error.into_response();
                }
                // A public path is the same for everyone, so an approval sent
                // there names no one and opens no session this site reads.
                if !public {
                    user = signer;
                }
                let cookie = if bound || public {
                    Ok(None)
                } else if let Some(policy) = approval_policy {
                    approval::issue_cookie(&app, &request, policy, generation, user.clone())
                } else {
                    upstream
                        .sessions
                        .issue(generation, user.as_deref(), app.session_ttl(&user))
                        .map(|(cookie, _)| Some(cookie))
                        .map_err(ApiError::internal)
                };
                request.headers_mut().remove(AUTHORIZATION);
                match cookie {
                    Ok(cookie) => cookie,
                    Err(error) => return error.into_response(),
                }
            }
            Err(error) => return error.into_response(),
        }
    } else {
        None
    };
    let mut parts = upstream.origin.clone().into_parts();
    parts.path_and_query = request.uri().path_and_query().cloned();
    let Ok(uri) = Uri::from_parts(parts) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    *request.uri_mut() = uri;
    *request.version_mut() = axum::http::Version::HTTP_11;
    let headers = request.headers_mut();
    headers.remove(HOST);
    remove_headers(headers, |name| {
        name == "forwarded"
            || name == "x-real-ip"
            || name.starts_with("x-forwarded-")
            || upstream.protected_paths.is_some()
                && [
                    "x-original-url",
                    "x-original-uri",
                    "x-original-path",
                    "x-rewrite-url",
                    "x-rewrite-uri",
                    "x-envoy-original-path",
                    // Approvals are bound to the method the gateway sees.
                    "x-http-method-override",
                    "x-http-method",
                    "x-method-override",
                ]
                .contains(&name)
    });
    if let Some(identity) = &upstream.user_headers {
        identity.apply(headers, user.as_deref());
    }
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    if let Ok(host) = HeaderValue::from_str(&forwarded_host(&host)) {
        headers.insert("x-forwarded-host", host);
    }
    filter_cookies(headers, COOKIE);

    let sent = Arc::new(AtomicU64::new(0));
    let request = request.map(|body| upload_body(body, sent.clone()));
    let mut response =
        match response_head(app.http_client.request(request), &sent, UPSTREAM_TIMEOUT).await {
            Some(Ok(response)) if response.status() == StatusCode::SWITCHING_PROTOCOLS => {
                StatusCode::BAD_GATEWAY.into_response()
            }
            Some(Ok(response)) => response.map(|body| relay_body(Body::new(body), Some(permit))),
            Some(Err(error)) => {
                eprintln!("HTTP upstream request failed: {error}");
                StatusCode::BAD_GATEWAY.into_response()
            }
            None => StatusCode::GATEWAY_TIMEOUT.into_response(),
        };
    if strip_hop_headers(response.headers_mut()).is_err() {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    filter_cookies(response.headers_mut(), SET_COOKIE);
    if let Some(session) = session {
        response.headers_mut().append(SET_COOKIE, session);
    }
    if !public {
        response.headers_mut().insert(CACHE_CONTROL, NO_STORE);
    }
    response
}

fn wants_login(request: &Request) -> bool {
    let path = request.uri().path();
    request.method() == Method::GET
        && path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && request
            .headers()
            .get(ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(',')
                    .any(|media| media.trim().starts_with("text/html"))
            })
}

pub(crate) fn strip_hop_headers(headers: &mut HeaderMap) -> Result<(), ()> {
    let mut nominated = Vec::new();
    for value in headers.get_all(CONNECTION) {
        for token in value
            .to_str()
            .map_err(|_| ())?
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
        {
            let name = HeaderName::from_bytes(token.as_bytes()).map_err(|_| ())?;
            if [HOST, CONTENT_LENGTH, TRANSFER_ENCODING].contains(&name) {
                return Err(());
            }
            nominated.push(name);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        HeaderName::from_static(approval::HEADER),
        HeaderName::from_static("proxy-authentication-info"),
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
    Ok(())
}

/// A header name with each `_` read as `-`. Stacks that turn header names
/// into CGI variables read `X_User` and `X-User` alike, as `HTTP_X_USER`.
pub(crate) fn dashed(name: &str) -> Cow<'_, str> {
    if name.contains('_') {
        Cow::Owned(name.replace('_', "-"))
    } else {
        Cow::Borrowed(name)
    }
}

/// Removes every header whose [`dashed`] name `removed` names.
pub(crate) fn remove_headers(headers: &mut HeaderMap, removed: impl Fn(&str) -> bool) {
    let names: Vec<_> = headers
        .keys()
        .filter(|name| removed(&dashed(name.as_str())))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

fn forwarded_host(host: &Endpoint) -> String {
    approval::site_origin(host)["https://".len()..].to_owned()
}

fn filter_cookies(headers: &mut HeaderMap, name: HeaderName) {
    if name == COOKIE {
        // HTTP/2 clients may split cookies over several fields. An HTTP/1.1
        // upstream expects them in one (RFC 9113 section 8.2.3).
        let cookies = headers
            .get_all(&name)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|line| line.split(';'))
            .map(str::trim)
            .filter(|pair| !pair.is_empty() && session_value(pair).is_none())
            .collect::<Vec<_>>()
            .join("; ");
        headers.remove(&name);
        if !cookies.is_empty()
            && let Ok(cookies) = HeaderValue::from_str(&cookies)
        {
            headers.insert(&name, cookies);
        }
        return;
    }
    let entries: Vec<_> = headers
        .get_all(&name)
        .iter()
        .filter(|header| {
            header.to_str().is_ok_and(|line| {
                let pair = line.split_once(';').map_or(line, |(pair, _)| pair);
                session_value(pair).is_none()
            })
        })
        .cloned()
        .collect();
    headers.remove(&name);
    for entry in entries {
        headers.append(&name, entry);
    }
}

pub(crate) const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_UPLOAD_PROGRESS: u64 = 1024 * 1024;

pub(crate) fn upload_body(body: Body, sent: Arc<AtomicU64>) -> Body {
    Body::new(relay_body(body, None).map_frame(move |frame| {
        if let Some(data) = frame.data_ref() {
            sent.fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        frame
    }))
}

/// Waits for an upstream's response head. The limit restarts after each
/// `window` in which the request body moved at least `MIN_UPLOAD_PROGRESS`
/// bytes, so a large upload is not cut off while a stalled one still is.
pub(crate) async fn response_head<F: Future>(
    response: F,
    sent: &AtomicU64,
    window: Duration,
) -> Option<F::Output> {
    let mut response = std::pin::pin!(response);
    let mut seen = 0;
    loop {
        if let Ok(output) = timeout(window, response.as_mut()).await {
            return Some(output);
        }
        let total = sent.load(Ordering::Relaxed);
        if total - seen < MIN_UPLOAD_PROGRESS {
            return None;
        }
        seen = total;
    }
}

pub(crate) fn relay_body(body: Body, permit: Option<Slot>) -> Body {
    Body::new(body.map_frame(move |frame| {
        let _permit = &permit;
        if frame.is_trailers() {
            Frame::data(Bytes::new())
        } else {
            frame
        }
    }))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod load;

#[cfg(test)]
mod pentest;
