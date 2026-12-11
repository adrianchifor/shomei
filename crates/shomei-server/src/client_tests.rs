//! The client SDK against a live gateway listener.

use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};

use http_body_util::{BodyExt, Empty, Full};
use hyper::{
    Request, StatusCode,
    body::{Bytes, Incoming},
    header::HOST,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_65};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use shomei_client::{
    Client, Credentials, KeyModel, Prompt, Zeroizing, destination, https_origin, tls_client,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::{
    Capacity, forward,
    tls::{csr_key, tests::server_fixture},
};

#[tokio::test]
async fn mtls_tunnels_keep_their_connection_slot_until_they_close() {
    let (identity, roots) = server_fixture();
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let proxy = Arc::new(
        forward::Gateway::new(
            Default::default(),
            toml::from_str(&format!(
                r#"
        [fleet]
        cidrs = ["127.0.0.1/32"]
        ports = [{}]
    "#,
                backend_addr.port()
            ))
            .unwrap(),
            4,
        )
        .unwrap(),
    );
    let backend = tokio::spawn(async move {
        loop {
            let (mut socket, _) = backend.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = socket.read(&mut [0]).await;
            });
        }
    });
    let listener = crate::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let capacity = crate::Capacity::new(8, 25);
    let tls = identity.server(Some(&proxy.issuer)).unwrap();
    let handshakes = Capacity::new(8, 100);
    let (_generation, allowed) = watch::channel(0);
    let gateway = proxy.clone();
    let server = tokio::spawn(crate::serve(
        listener,
        capacity.clone(),
        move |socket, peer| {
            forward::serve(
                socket,
                peer,
                tls.clone(),
                gateway.clone(),
                handshakes.clone(),
                allowed.clone(),
            )
        },
    ));
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let issued = proxy
        .issuer
        .issue(&csr_key(&csr).unwrap(), 30, 0, 0)
        .unwrap();
    let tunnel = Credentials::from_parts(
        https_origin("https://localhost:8443").unwrap(),
        format!("localhost:{}", addr.port()),
        issued.expires_at,
        false,
        issued.certificate_pem,
        key.serialize_pem().into(),
    )
    .tunnel(roots)
    .unwrap();
    let target = destination(&backend_addr.to_string()).unwrap();

    let first = tunnel.open(target.clone()).await.unwrap();
    let second = tunnel.open(target.clone()).await.unwrap();
    assert!(tunnel.open(target.clone()).await.is_err());
    // Two held by tunnels, and one taken by the loop waiting to accept.
    assert_eq!((capacity.clients(), capacity.available()), (1, 5));
    assert_eq!(proxy.requests.available(), 2);

    drop(first);
    timeout(Duration::from_secs(2), async {
        while capacity.available() < 6 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a closed tunnel frees its connection slot");
    let third = tunnel.open(target).await.unwrap();
    assert_eq!((capacity.clients(), capacity.available()), (1, 5));
    assert_eq!(proxy.requests.available(), 2);
    drop((second, third));
    server.abort();
    backend.abort();
}

#[tokio::test]
async fn fixed_named_and_scoped_tcp_share_an_mtls_listener() {
    let (identity, roots) = server_fixture();
    let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let named_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let named_backend = named_listener.local_addr().unwrap().to_string();
    let fixed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixed_backend = fixed_listener.local_addr().unwrap().to_string();
    let https_addr = https.local_addr().unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = Arc::new(
        forward::Gateway::new(
            crate::config::TcpConfig {
                upstream: Some(fixed_backend.clone()),
                ..Default::default()
            },
            toml::from_str(&format!(
                r#"
        [fleet]
        cidrs = ["127.0.0.1/32"]
        ports = [{}]
    "#,
                https_addr.port()
            ))
            .unwrap(),
            8,
        )
        .unwrap()
        .with_tcp_upstreams(
            [
                ("ops.example.test:22".into(), named_backend.clone()),
                ("jobs.example.test:22".into(), named_backend),
            ]
            .into(),
        )
        .unwrap(),
    );
    forward::validate_scopes(&proxy.scopes).unwrap();
    let (generation, allowed) = watch::channel(0);
    let tls = identity.server(Some(&proxy.issuer)).unwrap();
    let handshakes = Capacity::new(8, 100);
    let proxy_for_server = proxy.clone();
    let gateway = tokio::spawn(async move {
        loop {
            let (socket, peer) = listener.accept().await.unwrap();
            tokio::spawn(forward::serve(
                socket,
                peer,
                tls.clone(),
                proxy_for_server.clone(),
                handshakes.clone(),
                allowed.clone(),
            ));
        }
    });
    let origin_tls = identity.server(None).unwrap();
    let https_server = tokio::spawn(async move {
        let (socket, _) = https.accept().await.unwrap();
        let stream = origin_tls.accept(socket).await.unwrap();
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|request: Request<Incoming>| async move {
                    assert_eq!(request.uri(), "/check");
                    Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from_static(
                        b"https ok",
                    ))))
                }),
            )
            .await;
    });

    let no_auth = TlsConnector::from(Arc::new(
        tls_client(roots.clone()).unwrap().with_no_client_auth(),
    ));
    if let Ok(mut stream) = no_auth
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
    {
        assert!(
            timeout(Duration::from_secs(2), stream.read(&mut [0]))
                .await
                .unwrap()
                .is_err()
        );
    }
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let issued = proxy
        .issuer
        .issue(&csr_key(&csr).unwrap(), 30, 0, 0)
        .unwrap();
    let key_pem = key.serialize_pem();
    let issued_for = |expires_at, direct, certificate_pem| {
        Credentials::from_parts(
            https_origin("https://localhost:8443").unwrap(),
            format!("localhost:{}", addr.port()),
            expires_at,
            direct,
            certificate_pem,
            key_pem.clone().into(),
        )
    };
    let credentials = issued_for(issued.expires_at, false, issued.certificate_pem.clone());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("creds");
    credentials.write(&path).unwrap();
    assert!(credentials.write(&path).is_err());
    let tunnel = Credentials::read(&path)
        .unwrap()
        .tunnel(roots.clone())
        .unwrap();
    let named_target = destination("ops.example.test:22").unwrap();
    assert!(
        tunnel
            .open(named_target.clone())
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("403")
    );
    let id = proxy
        .tcp_id(&crate::config::Endpoint::from_authority(&named_target, None).unwrap())
        .unwrap();
    let issued = proxy
        .issuer
        .issue(&csr_key(&csr).unwrap(), 30, 0, id)
        .unwrap();
    let named_tunnel = issued_for(issued.expires_at, false, issued.certificate_pem)
        .tunnel(roots.clone())
        .unwrap();
    assert!(
        named_tunnel
            .open(destination("jobs.example.test:22").unwrap())
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("403")
    );
    let echo = tokio::spawn(async move {
        let (mut socket, _) = named_listener.accept().await.unwrap();
        socket.write_all(b"named").await.unwrap();
    });
    let mut named = named_tunnel.open(named_target).await.unwrap();
    let mut reply = [0; 5];
    named.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"named");
    echo.await.unwrap();
    let fixed_target = destination(&fixed_backend).unwrap();
    assert!(
        tunnel
            .open(fixed_target.clone())
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("403")
    );
    let issued = proxy
        .issuer
        .issue(&csr_key(&csr).unwrap(), 30, 0, forward::FIXED_TCP_GRANT)
        .unwrap();
    let fixed = issued_for(issued.expires_at, true, issued.certificate_pem)
        .tunnel(roots.clone())
        .unwrap();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = fixed_listener.accept().await.unwrap();
        socket.write_all(b"fixed").await.unwrap();
    });
    let mut stream = fixed.open(fixed_target).await.unwrap();
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"fixed");
    echo.await.unwrap();
    let scoped = Credentials::read(&path).unwrap();
    let client_tls = tls_client(roots.clone())
        .unwrap()
        .with_client_auth_cert(
            vec![CertificateDer::from_pem_slice(scoped.certificate_pem().as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(scoped.key_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    let client = TlsConnector::from(Arc::new(client_tls))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    let (mut http, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = |uri: String| {
        Request::post(uri)
            .header(HOST, "other.invalid")
            .header(hyper::header::PROXY_AUTHORIZATION, "discard")
            .body(Full::new(Bytes::from_static(b"hello")))
            .unwrap()
    };
    let response = http
        .send_request(req(format!("http://{https_addr}/status?q=1")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    let disallowed_port = if https_addr.port() == 22 { 23 } else { 22 };
    let denied = tunnel
        .open(destination(&format!("127.0.0.1:{disallowed_port}")).unwrap())
        .await;
    assert!(denied.err().unwrap().to_string().contains("403"));
    let stream = tunnel
        .open(destination(&https_addr.to_string()).unwrap())
        .await
        .unwrap();
    let inner = TlsConnector::from(Arc::new(tls_client(roots).unwrap().with_no_client_auth()))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    let (mut https, conn) = hyper::client::conn::http1::handshake(TokioIo::new(inner))
        .await
        .unwrap();
    let mut relayed = tokio::spawn(conn);
    let response = https
        .send_request(
            Request::get("/check")
                .header(HOST, "localhost")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "https ok"
    );
    assert!(!relayed.is_finished());
    generation.send_replace(1);
    timeout(Duration::from_secs(2), &mut relayed)
        .await
        .unwrap()
        .unwrap()
        .ok();
    gateway.abort();
    https_server.abort();
}

/// Records what the person at the key is asked to approve, then stops the
/// call before it reaches a YubiKey.
#[derive(Debug, Default)]
struct Recorder(Mutex<Vec<String>>);

impl Prompt for Recorder {
    fn approving(&self, _: &str, purpose: &str) {
        // Panics unless the SDK calls this where blocking is allowed.
        tokio::runtime::Handle::current().block_on(async {});
        self.0.lock().unwrap().push(purpose.to_owned());
        panic!("stop before the YubiKey");
    }

    fn pin(&self) -> Option<Zeroizing<String>> {
        None
    }

    fn new_pin(&self) -> anyhow::Result<Zeroizing<String>> {
        anyhow::bail!("no PIN")
    }

    fn touch(&self, _: KeyModel) {}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forward_session_prompt_names_the_whole_scope() {
    let (identity, roots) = server_fixture();
    let tls = identity.server(None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = https_origin(&format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    let gateway = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tls.clone();
            tokio::spawn(async move {
                let stream = tls.accept(socket).await.unwrap();
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|request: Request<Incoming>| async move {
                            assert_eq!(request.uri(), "/_shomei/api/auth/start");
                            let started = serde_json::json!({
                                "challenge_id": uuid::Uuid::new_v4(),
                                "publicKey": {
                                    "challenge": "AAAA",
                                    "rpId": "localhost",
                                    "allowCredentials": [],
                                    "userVerification": "required",
                                },
                            });
                            Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from(
                                started.to_string(),
                            ))))
                        }),
                    )
                    .await;
            });
        }
    });
    let prompt = Arc::new(Recorder::default());
    let client = Client::new(origin, roots, prompt.clone()).unwrap();
    let url: shomei_client::Url = "http://status.internal.example.com/today".parse().unwrap();
    for scope in [None, Some("fleet")] {
        let (client, url) = (client.clone(), url.clone());
        let stopped = tokio::spawn(async move {
            let _ = client.forward_session(&url, scope).await;
        })
        .await;
        assert!(stopped.unwrap_err().is_panic());
    }
    assert_eq!(
        *prompt.0.lock().unwrap(),
        [
            "a reusable HTTP forward session for every destination in the forward scope of \
             http://status.internal.example.com",
            "a reusable HTTP forward session for every destination in scope fleet",
        ]
    );
    gateway.abort();
}
