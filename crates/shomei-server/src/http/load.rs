use std::time::Instant;

use http_body_util::Empty;
use rcgen::{KeyPair, PKCS_ML_DSA_65, generate_simple_self_signed};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
    time::{Instant as Deadline, sleep_until},
};
use tokio_rustls::TlsConnector;

use super::*;
use crate::{
    Capacity,
    forward::{self, FIXED_TCP_GRANT, Gateway},
    listen,
    tls::Identity,
};

const CLIENTS: usize = 2_000;
const ROUNDS: usize = 6;
const INTERVAL_MS: u64 = 500;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "loopback load test"]
async fn relay_load() {
    let dir = tempfile::tempdir().unwrap();
    let server = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, server.cert.pem()).unwrap();
    std::fs::write(&key, server.signing_key.serialize_pem()).unwrap();
    let identity = Identity::load(&cert, &key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(server.cert.der().clone()).unwrap();

    http_load(&identity, roots.clone(), dir.path()).await;
    tcp_load(&identity, roots).await;
}

async fn http_load(identity: &Identity, roots: RootCertStore, dir: &std::path::Path) {
    let upstream = listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let upstream_name = format!("http://{}", upstream.local_addr().unwrap());
    let backend = tokio::spawn(async move {
        axum::serve(upstream, Router::new().fallback(|| async { "pong" }))
            .await
            .unwrap();
    });
    let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("https://localhost:{}", addr.port());
    let identities_file = dir.join("identities.json");
    std::fs::write(&identities_file, "").unwrap();
    let config = Config {
        origin: origin.parse().unwrap(),
        https_bind: addr,
        tls_cert: dir.join("cert.pem"),
        tls_key: dir.join("key.pem"),
        state_dir: dir.into(),
        identities_file,
        allow_yubikey_4: false,
        allow_older_yubikey_5: false,
        http_upstream: Some(upstream_name.parse().unwrap()),
        forwarding: false,
        http_forwarding: true,
        scopes: Default::default(),
        hostnames: Default::default(),
        http_upstreams: Default::default(),
        tcp_upstreams: Default::default(),
        protected_paths: None,
        protected_session_ttl_seconds: 0,
        user_header: None,
        user_headers: Default::default(),
        user_headers_file: None,
        session_ttl_seconds: 600,
        user_ttls: Default::default(),
        user_ttls_file: None,
        tcp: Default::default(),
        tailscale_ssh: None,
        ui: Default::default(),
        // Every client connects from loopback.
        limits: crate::config::Limits {
            per_ip_percent: 100,
            ..Default::default()
        },
    };
    let handshakes = Capacity::new(config.limits.tls_handshakes, config.limits.per_ip_percent);
    let state = super::state(config, None).unwrap();
    let router = routes(state.clone());
    let gateway_state = state.clone();
    let tls = identity.server(None).unwrap();
    let capacity = state.connections.clone();
    let gateway = tokio::spawn(crate::serve(listener, capacity, move |socket, peer| {
        super::serve(
            socket,
            peer,
            tls.clone(),
            router.clone(),
            gateway_state.clone(),
            handshakes.clone(),
        )
    }));
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let uri: Uri = format!("{origin}/resource").parse().unwrap();

    let startup = Instant::now();
    let opening = Arc::new(Semaphore::new(128));
    let mut clients = JoinSet::new();
    for _ in 0..CLIENTS {
        let opening = opening.clone();
        let connector = connector.clone();
        let (cookie, _) = state.upstreams[&state.canonical]
            .sessions
            .issue(state.auth.generation(), None, 600)
            .unwrap();
        let cookie =
            HeaderValue::from_str(cookie.to_str().unwrap().split_once(';').unwrap().0).unwrap();
        let uri = uri.clone();
        clients.spawn(async move {
            let _slot = opening.acquire_owned().await.unwrap();
            let tls = connect(addr, connector).await;
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let (mut client, driving) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .unwrap();
            let connection = tokio::spawn(driving);
            http_exchange(&mut client, uri, &cookie).await;
            (client, cookie, connection)
        });
    }
    let clients = clients.join_all().await;
    println!(
        "HTTPS connected {CLIENTS} clients in {:.2?}",
        startup.elapsed()
    );
    let mut jobs = JoinSet::new();
    let start = Deadline::now() + Duration::from_millis(50);
    for (index, (mut client, cookie, connection)) in clients.into_iter().enumerate() {
        let uri = uri.clone();
        jobs.spawn(async move {
            let mut latencies = Vec::with_capacity(ROUNDS);
            for round in 0..ROUNDS {
                sleep_until(slot(start, index, round)).await;
                let request_start = Instant::now();
                http_exchange(&mut client, uri.clone(), &cookie).await;
                latencies.push(request_start.elapsed());
            }
            connection.abort();
            latencies
        });
    }
    report("HTTPS HTTP/2", start, jobs.join_all().await);
    gateway.abort();
    backend.abort();
}

async fn http_exchange(
    client: &mut hyper::client::conn::http2::SendRequest<Empty<Bytes>>,
    uri: Uri,
    cookie: &HeaderValue,
) {
    let request = hyper::Request::get(uri)
        .header(COOKIE, cookie)
        .body(Empty::new())
        .unwrap();
    let response = client.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "pong"
    );
}

async fn tcp_load(identity: &Identity, roots: RootCertStore) {
    let upstream = listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let upstream_addr = upstream.local_addr().unwrap().to_string();
    let backend = tokio::spawn(crate::serve(
        upstream,
        Capacity::new(4096, 100),
        |mut socket, _| async move {
            socket.set_nodelay(true).unwrap();
            let mut bytes = [0; 4];
            while socket.read_exact(&mut bytes).await.is_ok() {
                if socket.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        },
    ));
    let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = Arc::new(
        Gateway::new(
            crate::config::TcpConfig {
                upstream: Some(upstream_addr),
                ..Default::default()
            },
            Default::default(),
            8192,
        )
        .unwrap(),
    );
    let issuer_proxy = proxy.clone();
    let handshakes = Capacity::new(512, 100);
    let (_generation, allowed) = tokio::sync::watch::channel(0);
    let tls = identity.server(Some(&proxy.issuer)).unwrap();
    let gateway = tokio::spawn(crate::serve(
        listener,
        Capacity::new(4096, 100),
        move |socket, peer| {
            forward::serve(
                socket,
                peer,
                tls.clone(),
                proxy.clone(),
                handshakes.clone(),
                allowed.clone(),
            )
        },
    ));

    let client_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let public = crate::tls::ClientKey::of(&client_key);
    let cert = issuer_proxy
        .issuer
        .issue(&public, 300, 0, FIXED_TCP_GRANT)
        .unwrap();
    let cert = CertificateDer::from_pem_slice(cert.certificate_pem.as_bytes()).unwrap();
    let private = PrivatePkcs8KeyDer::from(client_key.serialize_der()).into();
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert], private)
        .unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let startup = Instant::now();
    let opening = Arc::new(Semaphore::new(128));
    let mut clients = JoinSet::new();
    for _ in 0..CLIENTS {
        let connector = connector.clone();
        let opening = opening.clone();
        clients.spawn(async move {
            let _slot = opening.acquire_owned().await.unwrap();
            let mut client = connect(addr, connector).await;
            tcp_exchange(&mut client).await;
            client
        });
    }
    let clients = clients.join_all().await;
    println!(
        "mTLS connected {CLIENTS} clients in {:.2?}",
        startup.elapsed()
    );
    let mut jobs = JoinSet::new();
    let start = Deadline::now() + Duration::from_millis(50);
    for (index, mut client) in clients.into_iter().enumerate() {
        jobs.spawn(async move {
            let mut latencies = Vec::with_capacity(ROUNDS);
            for round in 0..ROUNDS {
                sleep_until(slot(start, index, round)).await;
                let request_start = Instant::now();
                tcp_exchange(&mut client).await;
                latencies.push(request_start.elapsed());
            }
            latencies
        });
    }
    report("TCP mTLS", start, jobs.join_all().await);
    gateway.abort();
    backend.abort();
}

async fn connect(
    addr: SocketAddr,
    connector: TlsConnector,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let connection = TcpStream::connect(addr).await.unwrap();
    connection.set_nodelay(true).unwrap();
    connector
        .connect(ServerName::try_from("localhost").unwrap(), connection)
        .await
        .unwrap()
}

async fn tcp_exchange(client: &mut tokio_rustls::client::TlsStream<TcpStream>) {
    client.write_all(b"ping").await.unwrap();
    let mut response = [0; 4];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"ping");
}

fn slot(start: Deadline, index: usize, round: usize) -> Deadline {
    start + Duration::from_millis((index as u64 % INTERVAL_MS) + round as u64 * INTERVAL_MS)
}

fn report(label: &str, start: Deadline, batches: Vec<Vec<Duration>>) {
    let mut values: Vec<_> = batches.into_iter().flatten().collect();
    values.sort_unstable();
    assert_eq!(values.len(), CLIENTS * ROUNDS);
    let percentile = |p| values[(values.len() - 1) * p / 100];
    println!(
        "{label}: {CLIENTS} clients, {:.0} ops/s, p50 {:?}, p95 {:?}, p99 {:?}",
        values.len() as f64 / start.elapsed().as_secs_f64(),
        percentile(50),
        percentile(95),
        percentile(99)
    );
}
