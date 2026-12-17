mod auth;
#[cfg(test)]
mod client_tests;
mod config;
mod forward;
mod http;
mod session;
mod tailscale;
mod tls;
mod ui;

use std::{
    collections::HashMap,
    future, io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use crate::{
    config::{Config, Limits},
    tls::Identity,
};
use anyhow::{Context, Result};
use clap::Parser;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use rustls::server::Acceptor;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpSocket, TcpStream},
    signal::unix::{SignalKind, signal},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{MissedTickBehavior, interval, sleep, timeout},
};
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor, server::TlsStream};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ACCEPT_FAILURES: u32 = 100;
/// Open files besides client and upstream sockets: listeners, the runtime,
/// allowlist and config reads, DNS lookups and Tailscale calls.
const RESERVED_FILES: u64 = 256;
/// macOS may refuse an unlimited soft limit on open files, and documents this
/// value, its OPEN_MAX, as one to ask for instead.
const OPEN_MAX: u64 = 10_240;

// Release builds set SHOMEI_VERSION to the release tag.
const VERSION: &str = match option_env!("SHOMEI_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser)]
#[command(name = "shomei-server", version = VERSION, about = "YubiKey authentication proxy")]
struct Arguments {
    /// Gateway configuration file.
    #[arg(value_name = "CONFIG", default_value = "shomei.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let path = Arguments::parse().config;
    let open_files = raise_open_file_limit();
    let mut config = Config::load(&path)?;
    let needed = open_files_needed(
        &config.limits,
        config.tcp_enabled(),
        config.forwarding && config.http_forwarding,
    );
    if let Some(limit) = open_files.filter(|&limit| limit < needed) {
        eprintln!(
            "The open-file limit is {limit}, and [limits] can use {needed} open files. Raise the service's open-file limit, for example with LimitNOFILE={needed} in a systemd unit, or lower [limits]."
        );
    }
    let identity = Identity::load(&config.tls_cert, &config.tls_key)?;
    let https_bind = config.https_bind;
    let https_tls = identity.server(None)?;
    let tcp = if config.tcp_enabled() {
        let tcp = std::mem::take(&mut config.tcp);
        let routes = std::mem::take(&mut config.tcp_upstreams);
        let scopes = if config.forwarding {
            std::mem::take(&mut config.scopes)
        } else {
            Default::default()
        };
        let listener = listen(tcp.bind).context("bind TCP listener")?;
        let gateway = Arc::new(
            forward::Gateway::new(tcp, scopes, config.limits.http_requests)?
                .with_tcp_upstreams(routes)?,
        );
        let tls = identity.server(Some(&gateway.issuer))?;
        Some((listener, gateway, tls))
    } else {
        None
    };
    let tcp_capacity = Capacity::new(config.limits.tcp_connections, config.limits.per_ip_percent);
    let handshakes = || Capacity::new(config.limits.tls_handshakes, config.limits.per_ip_percent);
    let (https_handshakes, tcp_handshakes) = (handshakes(), handshakes());
    let (app, state) = http::app(config, tcp.as_ref().map(|(_, gateway, _)| gateway.clone()))?;
    let https_capacity = state.connections.clone();
    let auth = state.auth.clone();
    let mut terminate = signal(SignalKind::terminate())?;
    let https = listen(https_bind).context("bind HTTPS listener")?;
    let generation = auth.subscribe_generation();
    let reloader = tokio::spawn(reload_identities(auth));
    let header_reloader = tokio::spawn(reload_user_tables(
        "user headers",
        state.user_header_files(),
        config::UserHeaders::reload,
    ));
    let ttl_reloader = tokio::spawn(reload_user_tables(
        "user TTLs",
        state.user_ttls_file().into_iter().collect(),
        config::UserTtls::reload,
    ));
    eprintln!("HTTPS listening on {}", https.local_addr()?);
    if let Some((listener, _, _)) = &tcp {
        eprintln!("mTLS listening on {}", listener.local_addr()?);
    }

    tokio::select! {
        result = serve(https, https_capacity, move |socket, peer| http::serve(socket, peer, https_tls.clone(), app.clone(), state.clone(), https_handshakes.clone())) => result?,
        result = async {
            let Some((listener, gateway, tls)) = tcp else { return future::pending().await };
            serve(listener, tcp_capacity, move |socket, peer| forward::serve(socket, peer, tls.clone(), gateway.clone(), tcp_handshakes.clone(), generation.clone())).await
        } => result?,
        result = tokio::signal::ctrl_c() => result?,
        _ = terminate.recv() => {},
    }
    reloader.abort();
    header_reloader.abort();
    ttl_reloader.abort();
    Ok(())
}

/// Raises the soft limit on open files to the hard limit and returns the soft
/// limit it ends with, or `None` when that is unlimited.
fn raise_open_file_limit() -> Option<u64> {
    let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
    let fallback = maximum.map_or(OPEN_MAX, |maximum| maximum.min(OPEN_MAX));
    let raise = |target: Option<u64>| {
        let limit = Rlimit {
            current: target,
            maximum,
        };
        current.is_some_and(|current| target.is_none_or(|target| target > current))
            && setrlimit(Resource::Nofile, limit).is_ok()
    };
    if !raise(maximum) {
        raise(Some(fallback));
    }
    getrlimit(Resource::Nofile).current
}

/// The open files that `[limits]` can use at once. An HTTPS connection, a
/// tunnel to one of the gateway's own sites and a request to an HTTP upstream
/// each hold one socket. A forward request or tunnel and an mTLS connection
/// can hold two, the client's and the upstream's: a tunnel keeps its client
/// socket after it leaves its connection's slot.
fn open_files_needed(limits: &Limits, tcp: bool, https_tunnels: bool) -> u64 {
    let [connections, tcp_connections, requests] = [
        limits.https_connections,
        limits.tcp_connections,
        limits.http_requests,
    ]
    .map(|limit| limit as u64);
    let mut needed = RESERVED_FILES + connections + requests;
    if https_tunnels {
        needed += connections;
    }
    if tcp {
        needed += 2 * (tcp_connections + requests);
    }
    needed
}

async fn reload_identities(auth: Arc<auth::Auth>) {
    let mut timer = interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    timer.tick().await;
    let mut last_error = None;
    loop {
        timer.tick().await;
        let auth = auth.clone();
        let result = tokio::task::spawn_blocking(move || auth.reload()).await;
        let error = match result {
            Ok(Ok(true)) => {
                eprintln!("Reloaded YubiKey identities");
                last_error = None;
                continue;
            }
            Ok(Ok(false)) => continue,
            Ok(Err(error)) => format!("{error:#}"),
            Err(error) => error.to_string(),
        };
        if last_error.as_ref() != Some(&error) {
            eprintln!("Identity reload failed, keeping the last valid file: {error}");
            last_error = Some(error);
        }
    }
}

/// Reads each table's file again every second, as `reload` does for one.
async fn reload_user_tables<T: Clone + Send + 'static>(
    what: &'static str,
    tables: Vec<T>,
    reload: fn(&T) -> Result<bool>,
) {
    if tables.is_empty() {
        return;
    }
    let mut timer = interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    timer.tick().await;
    let mut last_errors = vec![None; tables.len()];
    loop {
        timer.tick().await;
        for (table, last_error) in tables.iter().zip(&mut last_errors) {
            let reloading = table.clone();
            let result = tokio::task::spawn_blocking(move || reload(&reloading)).await;
            let error = match result {
                Ok(Ok(changed)) => {
                    if changed {
                        eprintln!("Reloaded {what}");
                    }
                    *last_error = None;
                    continue;
                }
                Ok(Err(error)) => format!("{error:#}"),
                Err(error) => error.to_string(),
            };
            if last_error.as_ref() != Some(&error) {
                eprintln!("Reload of {what} failed, keeping the last valid file: {error}");
                *last_error = Some(error);
            }
        }
    }
}

fn listen(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(4096)
}

/// Completes a TLS handshake. A connection waits for its ClientHello without a
/// handshake slot, so idle sockets cannot keep other clients from connecting,
/// and then needs a slot within its client's share of them.
async fn accept_tls<IO>(
    io: IO,
    peer: IpAddr,
    tls: &TlsAcceptor,
    handshakes: &Capacity,
) -> Option<TlsStream<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let hello = timeout(
        HANDSHAKE_TIMEOUT,
        LazyConfigAcceptor::new(Acceptor::default(), io),
    )
    .await
    .ok()?
    .ok()?;
    timeout(HANDSHAKE_TIMEOUT, async {
        let _slot = handshakes.acquire(peer).await?;
        hello.into_stream(tls.config().clone()).await.ok()
    })
    .await
    .ok()
    .flatten()
}

/// The address a client is counted under: the IPv4 address, or the /64 that
/// an IPv6 address belongs to, since one host usually holds a whole /64.
/// A Tailscale IPv6 address counts as itself: each is a single device, and
/// the devices of every tailnet share one prefix.
pub fn client_key(ip: IpAddr) -> IpAddr {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V6(v6) if !config::is_tailnet_ip(ip) => {
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64)))
        }
        ip => ip,
    }
}

#[derive(Clone)]
pub struct Capacity {
    slots: Arc<Semaphore>,
    clients: Arc<Clients>,
}

struct Clients {
    share: usize,
    held: Mutex<HashMap<IpAddr, usize>>,
}

// The share is released before the slot, so a freed slot never finds its
// client still counted.
pub struct Slot {
    _share: Option<Share>,
    _slot: OwnedSemaphorePermit,
}

struct Share {
    clients: Arc<Clients>,
    client: IpAddr,
}

impl Capacity {
    pub fn new(limit: usize, percent: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit)),
            clients: Arc::new(Clients {
                share: (limit * percent / 100).max(1),
                held: Mutex::default(),
            }),
        }
    }

    /// The same slots with a separate count of client shares.
    pub fn with_shares(&self, limit: usize, percent: usize) -> Self {
        Self {
            slots: self.slots.clone(),
            ..Self::new(limit, percent)
        }
    }

    /// A separate limit of `slots` whose client shares are counted together
    /// with this capacity's.
    pub fn with_slots(&self, slots: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(slots)),
            clients: self.clients.clone(),
        }
    }

    /// Takes a slot if one is free and `client` is within its share. `None`
    /// takes a slot without counting it against any client.
    pub fn try_acquire(&self, client: Option<IpAddr>) -> Option<Slot> {
        let slot = self.slots.clone().try_acquire_owned().ok()?;
        self.claim(slot, client)
    }

    /// Waits for a slot for `client`, or returns `None` at once when the
    /// client already holds its share. The share is counted before waiting,
    /// so a client over it never takes a place in the queue ahead of others.
    pub async fn acquire(&self, client: IpAddr) -> Option<Slot> {
        let share = self.share(client)?;
        let slot = self.slots.clone().acquire_owned().await.ok()?;
        Some(Slot {
            _share: Some(share),
            _slot: slot,
        })
    }

    fn claim(&self, slot: OwnedSemaphorePermit, client: Option<IpAddr>) -> Option<Slot> {
        let share = match client {
            Some(client) => Some(self.share(client)?),
            None => None,
        };
        Some(Slot {
            _share: share,
            _slot: slot,
        })
    }

    fn share(&self, client: IpAddr) -> Option<Share> {
        let client = client_key(client);
        let mut held = self
            .clients
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(client).or_default();
        if *count >= self.clients.share {
            return None;
        }
        *count += 1;
        Some(Share {
            clients: self.clients.clone(),
            client,
        })
    }

    #[cfg(test)]
    pub fn clients(&self) -> usize {
        self.clients.held.lock().unwrap().len()
    }

    #[cfg(test)]
    pub fn available(&self) -> usize {
        self.slots.available_permits()
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self
            .clients
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.client);
            }
        }
    }
}

async fn serve<F>(
    listener: TcpListener,
    capacity: Capacity,
    handle: impl Fn(TcpStream, SocketAddr) -> F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut failures = 0;
    loop {
        let permit = capacity
            .slots
            .clone()
            .acquire_owned()
            .await
            .expect("connection semaphore stays open");
        let (socket, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(error) if matches!(error.raw_os_error(), Some(23 | 24)) => {
                sleep(Duration::from_millis(100)).await;
                continue;
            }
            // Other errors are usually transient, such as a peer that reset
            // while queued or a kernel short of buffers. Stop only when the
            // listener keeps failing, so a supervisor can restart the gateway.
            Err(error) if failures < MAX_ACCEPT_FAILURES => {
                if failures == 0 {
                    eprintln!("Accepting a connection failed, retrying: {error}");
                }
                failures += 1;
                sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(error) => return Err(error),
        };
        failures = 0;
        let Some(permit) = capacity.claim(permit, Some(peer.ip())) else {
            continue;
        };
        let connection = handle(socket, peer);
        tokio::spawn(async move {
            connection.await;
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn a_client_over_its_share_does_not_wait_for_a_slot() {
        let capacity = Capacity::new(2, 50);
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        let first = capacity.acquire(ip("192.0.2.1")).await.unwrap();
        let _second = capacity.acquire(ip("192.0.2.2")).await.unwrap();
        let mut waiting = Box::pin(capacity.acquire(ip("192.0.2.3")));
        assert!(
            timeout(Duration::from_millis(50), &mut waiting)
                .await
                .is_err()
        );
        let refused = timeout(Duration::from_secs(1), capacity.acquire(ip("192.0.2.3"))).await;
        assert!(
            matches!(refused, Ok(None)),
            "a client over its share queued"
        );
        drop(first);
        let third = waiting.await.unwrap();
        let mut abandoned = Box::pin(capacity.acquire(ip("192.0.2.1")));
        assert!(
            timeout(Duration::from_millis(50), &mut abandoned)
                .await
                .is_err()
        );
        assert_eq!(capacity.clients(), 3);
        drop(abandoned);
        assert_eq!((capacity.clients(), capacity.available()), (2, 0));
        drop(third);
        assert_eq!((capacity.clients(), capacity.available()), (1, 1));
    }

    #[test]
    fn a_client_address_holds_at_most_its_share() {
        let capacity = Capacity::new(8, 25);
        let ip = |ip: &str| Some(ip.parse::<IpAddr>().unwrap());
        let held: Vec<_> = ["2001:db8::1", "2001:db8::2"]
            .into_iter()
            .map(|client| capacity.try_acquire(ip(client)).unwrap())
            .collect();
        assert!(capacity.try_acquire(ip("2001:db8::ffff")).is_none());
        let other = capacity.try_acquire(ip("2001:db8:0:1::1")).unwrap();
        let v4 = capacity.try_acquire(ip("192.0.2.1")).unwrap();
        let mapped = capacity.try_acquire(ip("::ffff:192.0.2.1")).unwrap();
        assert!(capacity.try_acquire(ip("192.0.2.1")).is_none());
        let uncounted: Vec<_> = (0..3)
            .map(|_| capacity.try_acquire(None).unwrap())
            .collect();
        assert_eq!(capacity.available(), 0);
        assert!(capacity.try_acquire(ip("192.0.2.2")).is_none());
        assert_eq!(capacity.clients(), 3);
        drop((held, other, v4, mapped, uncounted));
        assert_eq!(capacity.clients(), 0);
        assert_eq!(capacity.available(), 8);
        let tiny = Capacity::new(3, 1);
        let _one = tiny.try_acquire(ip("192.0.2.1")).unwrap();
        assert!(tiny.try_acquire(ip("192.0.2.1")).is_none());
        let tunnels = capacity.with_slots(8);
        let _connection = capacity.try_acquire(ip("192.0.2.1")).unwrap();
        let _tunnel = tunnels.try_acquire(ip("192.0.2.1")).unwrap();
        assert!(tunnels.try_acquire(ip("192.0.2.1")).is_none());
        assert_eq!(tunnels.available(), 7);
    }

    #[test]
    fn each_tailnet_ipv6_address_is_its_own_client() {
        let capacity = Capacity::new(16, 1);
        let ip = |ip: &str| Some(ip.parse::<IpAddr>().unwrap());
        let held: Vec<_> = [
            "fd7a:115c:a1e0::51",
            "fd7a:115c:a1e0::52",
            "2001:db8::1",
            "100.64.0.1",
        ]
        .into_iter()
        .map(|client| capacity.try_acquire(ip(client)).unwrap())
        .collect();
        for same in ["fd7a:115c:a1e0::51", "2001:db8::2", "::ffff:100.64.0.1"] {
            assert!(capacity.try_acquire(ip(same)).is_none(), "{same}");
        }
        assert_eq!(capacity.clients(), 4);
        drop(held);
        assert_eq!(capacity.clients(), 0);
    }

    #[tokio::test]
    async fn connections_over_a_client_share_close_at_accept() {
        let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        let capacity = Capacity::new(4, 50);
        let accepted = Arc::new(Semaphore::new(0));
        let counted = accepted.clone();
        let server = tokio::spawn(serve(listener, capacity.clone(), move |mut socket, _| {
            counted.add_permits(1);
            async move {
                let _ = socket.read(&mut [0; 1]).await;
            }
        }));
        let first = TcpStream::connect(addr).await.unwrap();
        let second = TcpStream::connect(addr).await.unwrap();
        accepted.acquire_many(2).await.unwrap().forget();
        let mut refused = TcpStream::connect(addr).await.unwrap();
        let closed = timeout(Duration::from_secs(2), refused.read(&mut [0; 1])).await;
        assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
        assert_eq!(accepted.available_permits(), 0);
        // Two held, and one taken by the loop waiting to accept.
        assert_eq!((capacity.clients(), capacity.available()), (1, 1));
        drop(first);
        let mut third = TcpStream::connect(addr).await.unwrap();
        timeout(Duration::from_secs(2), accepted.acquire())
            .await
            .expect("a freed share admits a new connection")
            .unwrap()
            .forget();
        assert!(
            timeout(Duration::from_millis(200), third.read(&mut [0; 1]))
                .await
                .is_err()
        );
        drop((second, third));
        server.abort();
    }

    #[test]
    fn raises_the_open_file_limit_without_lowering_it() {
        let unlimited = |limit: Option<u64>| limit.unwrap_or(u64::MAX);
        let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
        let raised = raise_open_file_limit();
        assert_eq!(raised, getrlimit(Resource::Nofile).current);
        assert!(unlimited(raised) >= unlimited(current));
        assert!(unlimited(raised) >= unlimited(maximum).min(OPEN_MAX));
    }

    #[test]
    fn open_files_count_both_sockets_of_a_relay() {
        let limits = Limits::default();
        assert_eq!(open_files_needed(&limits, false, false), 12_544);
        assert_eq!(open_files_needed(&limits, true, false), 37_120);
        assert_eq!(open_files_needed(&limits, true, true), 41_216);
        let small = Limits {
            https_connections: 100,
            tcp_connections: 50,
            http_requests: 200,
            ..Limits::default()
        };
        assert_eq!(
            open_files_needed(&small, true, true),
            RESERVED_FILES + 100 + 200 + 100 + 2 * (50 + 200)
        );
    }
}
