use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::http;
use http_body_util::{Empty, Full};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener},
    time::sleep,
};
use tokio_rustls::TlsConnector;
use tower::ServiceExt;

use super::*;
use crate::{
    auth::tests::{TestSigner, test_auth},
    config::{TailscaleSshConfig, TcpConfig},
    forward,
    tls::tests::server_fixture,
};

#[tokio::test]
async fn approves_one_request_and_issues_a_reusable_site_session() {
    approves_one_request(false).await;
}

#[tokio::test]
async fn attested_yubikey_4_approves_deploy_and_tcp_grants() {
    approves_one_request(true).await;
}

#[tokio::test]
async fn http_forward_requires_signed_approvals_or_scoped_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let origin = "https://localhost:8443".parse().unwrap();
    let identities_file = dir.path().join("identities");
    let config = Config {
        origin,
        https_bind: "127.0.0.1:0".parse().unwrap(),
        tls_cert: "unused".into(),
        tls_key: "unused".into(),
        state_dir: dir.path().into(),
        identities_file: identities_file.clone(),
        allow_yubikey_4: false,
        allow_older_yubikey_5: false,
        http_upstream: None,
        forwarding: true,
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
        session_ttl_seconds: 60,
        user_ttls: Default::default(),
        user_ttls_file: None,
        tcp: TcpConfig::default(),
        tailscale_ssh: None,
        limits: Default::default(),
        ui: Default::default(),
    };
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &identities_file,
        &config.limits,
        false,
    );
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let secure = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain.local_addr().unwrap();
    let secure_addr = secure.local_addr().unwrap();
    let addr = listener.local_addr().unwrap();
    let gateway = Arc::new(
        forward::Gateway::new(
            TcpConfig::default(),
            toml::from_str(&format!(
                r#"
        [web]
        cidrs = ["127.0.0.1/32"]
        ports = [{}, {}]
        http_ports = [{}]
        https_ports = [{}]
    "#,
                plain_addr.port(),
                secure_addr.port(),
                plain_addr.port(),
                secure_addr.port(),
            ))
            .unwrap(),
            16,
        )
        .unwrap(),
    );
    let state = state_with_auth(config, auth, Some(gateway.clone())).unwrap();
    let router = routes(state.clone());
    let (identity, roots) = server_fixture();
    let tls = identity.http1_server().unwrap();
    let app = state.clone();
    let proxy_router = router.clone();
    let proxy = tokio::spawn(async move {
        let (socket, peer) = listener.accept().await.unwrap();
        super::serve(socket, peer, tls, proxy_router, app, Capacity::new(16, 100)).await;
    });
    let http_server = tokio::spawn(async move {
        let app = Router::new().fallback(move |request: Request| async move {
            if request.uri() == "/proxy" {
                return (
                    StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    [(PROXY_AUTHENTICATE, "Basic")],
                    "upstream",
                )
                    .into_response();
            }
            assert_eq!(request.uri(), "/path?q=1");
            assert_eq!(request.headers()[HOST], plain_addr.to_string());
            assert_eq!(request.headers()[AUTHORIZATION], "Bearer upstream");
            assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
            "forwarded".into_response()
        });
        axum::serve(plain, app).await.unwrap();
    });
    let tls = identity.http1_server().unwrap();
    let https_server = tokio::spawn(async move {
        let (socket, _) = secure.accept().await.unwrap();
        let tls = tls.accept(socket).await.unwrap();
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(tls),
                service_fn(|request: hyper::Request<Incoming>| async move {
                    assert_eq!(request.uri(), "/tls");
                    assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                        Bytes::from_static(b"tunneled"),
                    )))
                }),
            )
            .await;
    });
    let tls = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let host = ServerName::try_from("localhost").unwrap();
    let socket = tls
        .connect(host.clone(), TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
        .await
        .unwrap();
    tokio::spawn(connection.with_upgrades());
    let request = |authorization: &str| {
        hyper::Request::get(format!("http://{plain_addr}/path?q=1"))
            .header(HOST, "replaced.test")
            .header(AUTHORIZATION, "Bearer upstream")
            .header(PROXY_AUTHORIZATION, authorization)
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    let unauthorized = client.send_request(request("")).await.unwrap();
    assert_eq!(
        unauthorized.status(),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED
    );
    assert_eq!(unauthorized.headers()[PROXY_AUTHENTICATE], "Shomei");
    let challenge = async |counter| {
        let start = send(
            &router,
            post_json(
                "/_shomei/api/auth/start",
                json!({ "http_destination": format!("http://{plain_addr}/path?q=1") }),
            ),
        )
        .await;
        assert_eq!(start.status(), StatusCode::OK);
        signed_answer(&signer, &json_body(start).await, counter)
    };
    let answer = challenge(1).await;
    let assertion = format!("Shomei {}", URL_SAFE_NO_PAD.encode(answer.to_string()));
    let approved = client.send_request(request(&assertion)).await.unwrap();
    assert_eq!(
        approved.into_body().collect().await.unwrap().to_bytes(),
        "forwarded"
    );
    assert_eq!(
        client
            .send_request(request(&assertion))
            .await
            .unwrap()
            .status(),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED
    );

    let issued = send(
        &router,
        post_json("/_shomei/api/auth/finish", challenge(2).await),
    )
    .await;
    assert_eq!(issued.status(), StatusCode::OK);
    assert!(!issued.headers().contains_key(SET_COOKIE));
    let issued = json_body(issued).await;
    let token = issued["proxy_session"].as_str().unwrap();
    assert!(token.starts_with("web."));
    let authorization = format!("Shomei-Session {token}");
    let tampered = authorization.replace(" web.", " other.");
    assert_eq!(
        client
            .send_request(request(&tampered))
            .await
            .unwrap()
            .status(),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED
    );
    let approved = client.send_request(request(&authorization)).await.unwrap();
    assert_eq!(
        approved.into_body().collect().await.unwrap().to_bytes(),
        "forwarded"
    );
    let upstream_challenge = hyper::Request::get(format!("http://{plain_addr}/proxy"))
        .header(PROXY_AUTHORIZATION, &authorization)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let relayed = client.send_request(upstream_challenge).await.unwrap();
    assert_eq!(relayed.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert!(!relayed.headers().contains_key(PROXY_AUTHENTICATE));
    assert_eq!(
        relayed.into_body().collect().await.unwrap().to_bytes(),
        "upstream"
    );

    let csr = CertificateParams::default()
        .serialize_request(&KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap())
        .unwrap()
        .pem()
        .unwrap();
    let start = send(
        &router,
        post_json(
            "/_shomei/api/auth/start",
            json!({ "tcp_destination": secure_addr.to_string(), "client_csr_pem": csr }),
        ),
    )
    .await;
    assert_eq!(start.status(), StatusCode::OK);
    let answer = signed_answer(&signer, &json_body(start).await, 3);
    let issued = send(&router, post_json("/_shomei/api/auth/finish", answer)).await;
    assert_eq!(issued.status(), StatusCode::OK);
    let issued = json_body(issued).await;
    let leaf =
        CertificateDer::from_pem_slice(issued["certificate_pem"].as_str().unwrap().as_bytes())
            .unwrap();
    assert_eq!(crate::tls::client_grant(&leaf).unwrap().1, 0);

    let connect = |addr: SocketAddr| {
        hyper::Request::builder()
            .method(Method::CONNECT)
            .uri(Uri::builder().authority(addr.to_string()).build().unwrap())
            .header(HOST, addr.to_string())
            .header(PROXY_AUTHORIZATION, &authorization)
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    assert_eq!(
        client
            .send_request(connect(plain_addr))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let response = client.send_request(connect(secure_addr)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let tunnel = TokioIo::new(hyper::upgrade::on(response).await.unwrap());
    let inner = tls.connect(host, tunnel).await.unwrap();
    let (mut client, conn) = hyper::client::conn::http1::handshake(TokioIo::new(inner))
        .await
        .unwrap();
    let mut connected = tokio::spawn(conn);
    let response = client
        .send_request(
            hyper::Request::get("/tls")
                .header(HOST, "localhost")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "tunneled"
    );
    assert!(!connected.is_finished());
    std::fs::write(identities_file, "").unwrap();
    assert!(state.auth.reload().unwrap());
    timeout(Duration::from_secs(2), &mut connected)
        .await
        .unwrap()
        .unwrap()
        .ok();
    proxy.abort();
    http_server.abort();
    https_server.abort();
}

#[tokio::test]
async fn forward_scopes_never_reach_a_reverse_upstream() {
    let reverse = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reverse_port = reverse.local_addr().unwrap().port();
    let other_port = other.local_addr().unwrap().port();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = format!(
        r#"
        origin = "https://localhost:8443"
        tls_cert = "unused"
        tls_key = "unused"
        state_dir = {:?}
        identities_file = {:?}
        http_upstream = "http://localhost:{reverse_port}"
        protected_paths = ["/api/deploy"]
        forwarding = true

        [scopes.web]
        allow_all = true
        https_ports = [{reverse_port}, {other_port}]
    "#,
        dir.path(),
        dir.path().join("identities"),
    );
    let config_file = dir.path().join("shomei.toml");
    std::fs::write(&config_file, config).unwrap();
    let mut config = Config::load(&config_file).unwrap();
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &config.identities_file,
        &config.limits,
        false,
    );
    let gateway = Arc::new(
        forward::Gateway::new(
            std::mem::take(&mut config.tcp),
            std::mem::take(&mut config.scopes),
            16,
        )
        .unwrap(),
    );
    let state = state_with_auth(config, auth, Some(gateway)).unwrap();
    let router = routes(state.clone());
    let servers = [(reverse, "reverse"), (other, "other")].map(|(listener, name)| {
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().fallback(move || async move { name }),
            )
            .await
            .unwrap();
        })
    });
    let reversed = send(&router, request("/").body(Body::empty()).unwrap()).await;
    assert_eq!(
        reversed.into_body().collect().await.unwrap().to_bytes(),
        "reverse"
    );

    let (identity, roots) = server_fixture();
    let tls = identity.http1_server().unwrap();
    let proxy = tokio::spawn({
        let router = router.clone();
        async move {
            let (socket, peer) = listener.accept().await.unwrap();
            super::serve(socket, peer, tls, router, state, Capacity::new(16, 100)).await;
        }
    });
    let tls = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let socket = tls
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
        .await
        .unwrap();
    tokio::spawn(connection.with_upgrades());
    let start = send(
        &router,
        post_json(
            "/_shomei/api/auth/start",
            json!({ "http_destination": format!("http://127.0.0.1:{other_port}/") }),
        ),
    )
    .await;
    assert_eq!(start.status(), StatusCode::OK);
    let answer = signed_answer(&signer, &json_body(start).await, 1);
    let issued = send(&router, post_json("/_shomei/api/auth/finish", answer)).await;
    assert_eq!(issued.status(), StatusCode::OK);
    let authorization = format!(
        "Shomei-Session {}",
        json_body(issued).await["proxy_session"].as_str().unwrap()
    );
    let get = |port: u16| {
        hyper::Request::get(format!("http://127.0.0.1:{port}/"))
            .header(PROXY_AUTHORIZATION, &authorization)
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    let connect = |port: u16| {
        hyper::Request::builder()
            .method(Method::CONNECT)
            .uri(format!("127.0.0.1:{port}"))
            .header(HOST, format!("127.0.0.1:{port}"))
            .header(PROXY_AUTHORIZATION, &authorization)
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    let refused = client.send_request(get(reverse_port)).await.unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let refused = client.send_request(connect(reverse_port)).await.unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let forwarded = client.send_request(get(other_port)).await.unwrap();
    assert_eq!(
        forwarded.into_body().collect().await.unwrap().to_bytes(),
        "other"
    );
    let tunneled = client.send_request(connect(other_port)).await.unwrap();
    assert_eq!(tunneled.status(), StatusCode::OK);
    proxy.abort();
    for server in servers {
        server.abort();
    }
}

#[tokio::test]
async fn selective_paths_require_fresh_approval_and_other_paths_are_public() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        origin: "https://localhost:8443".parse().unwrap(),
        https_bind: "127.0.0.1:0".parse().unwrap(),
        tls_cert: "unused".into(),
        tls_key: "unused".into(),
        state_dir: dir.path().into(),
        identities_file: dir.path().join("identities.json"),
        allow_yubikey_4: false,
        allow_older_yubikey_5: false,
        http_upstream: Some(
            format!("http://{}", upstream.local_addr().unwrap())
                .parse()
                .unwrap(),
        ),
        forwarding: false,
        http_forwarding: true,
        scopes: Default::default(),
        hostnames: Default::default(),
        http_upstreams: Default::default(),
        tcp_upstreams: Default::default(),
        protected_paths: Some(vec![ProtectedPath::Path("/api/deploy".into())]),
        protected_session_ttl_seconds: 0,
        user_header: None,
        user_headers: Default::default(),
        user_headers_file: None,
        session_ttl_seconds: 60,
        user_ttls: Default::default(),
        user_ttls_file: None,
        tcp: TcpConfig::default(),
        tailscale_ssh: None,
        limits: Default::default(),
        ui: Default::default(),
    };
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &config.identities_file,
        &config.limits,
        false,
    );
    let state = state_with_auth(config, auth, None).unwrap();
    let (cookie, _) = state.upstreams[&state.canonical]
        .sessions
        .issue(state.auth.generation(), None, 600)
        .unwrap();
    let cookie = cookie.to_str().unwrap().split(';').next().unwrap();
    let router = routes(state);
    let server = tokio::spawn(async move {
        let app = Router::new().fallback(|request: Request| async move {
            assert!(!request.headers().contains_key("x-original-url"));
            assert!(!request.headers().contains_key("x-http-method-override"));
            assert!(!request.headers().contains_key(AUTHORIZATION));
            (
                [(CACHE_CONTROL, "public, max-age=60")],
                format!("{} {}", request.method(), request.uri()),
            )
        });
        axum::serve(upstream, app).await.unwrap();
    });
    let mut unlisted = request("/").body(Body::empty()).unwrap();
    unlisted
        .headers_mut()
        .insert(HOST, HeaderValue::from_static("site.example.test"));
    let response = send(&router, unlisted).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "GET /"
    );
    for (method, path) in [
        (Method::GET, "/"),
        (Method::GET, "/assets/%6dain.js"),
        (Method::POST, "/api/deployments"),
    ] {
        let response = send(
            &router,
            request(path)
                .method(method.clone())
                .header(ACCEPT, "text/html")
                .header("x-original-url", "/api/deploy")
                .header("x-http-method-override", "DELETE")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "public, max-age=60");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            format!("{method} {path}")
        );
    }
    for (path, cache) in [
        ("/_shomei/approval.js", "no-cache"),
        ("/_shomei/seal.png", "no-cache"),
        ("/_shomei/geist.woff2", "max-age=86400"),
    ] {
        let fresh = send(&router, request(path).body(Body::empty()).unwrap()).await;
        assert_eq!(fresh.status(), StatusCode::OK);
        assert_eq!(fresh.headers()[CACHE_CONTROL], cache);
        assert!(
            fresh
                .headers()
                .contains_key(header::CONTENT_SECURITY_POLICY)
        );
        let tag = fresh.headers()[ETAG].clone();
        assert!(
            !fresh
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        for known in [
            tag.to_str().unwrap().to_owned(),
            format!("\"old\", W/{}", tag.to_str().unwrap()),
        ] {
            let cached = send(
                &router,
                request(path)
                    .header(IF_NONE_MATCH, known)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(cached.headers()[ETAG], tag);
            assert!(
                cached
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
        }
        let stale = request(path).header(IF_NONE_MATCH, "\"old\"");
        let stale = send(&router, stale.body(Body::empty()).unwrap()).await;
        assert_eq!(stale.status(), StatusCode::OK);
    }
    let worker = request("/sw.js").header("service-worker", "script");
    let worker = send(&router, worker.body(Body::empty()).unwrap()).await;
    assert_eq!(worker.status(), StatusCode::FORBIDDEN);
    let script = send(&router, request("/sw.js").body(Body::empty()).unwrap()).await;
    assert_eq!(script.status(), StatusCode::OK);
    for path in ["/_shomei/webauthn.js", "/_shomei/approval-popup"] {
        let worker = request(path).header("service-worker", "script");
        let worker = send(&router, worker.body(Body::empty()).unwrap()).await;
        assert_eq!(worker.status(), StatusCode::FORBIDDEN, "{path}");
        assert!(
            worker
                .headers()
                .contains_key(header::CONTENT_SECURITY_POLICY)
        );
    }
    for path in ["/_shomei", "/_shomei/", "/_shomei//x", "/_shomei/login/"] {
        let response = send(
            &router,
            request(path)
                .header(COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(
            response
                .headers()
                .contains_key(header::CONTENT_SECURITY_POLICY)
        );
    }
    let login = send(
        &router,
        request("/_shomei/login").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(login.headers()[CACHE_CONTROL], "private, no-store");
    for path in [
        "/api/deploy",
        "/API/DEPLOY",
        "/api/deploy/",
        "/api/deploy/jobs",
        "/api/deploy.json",
        "/api/%64eploy",
        "/api%2Fdeploy",
        "/api/public/../deploy",
        "/api/deploy;v=1",
    ] {
        let response = send(
            &router,
            request(path)
                .header(COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
    let start = send(&router, post_json("/_shomei/api/auth/start", json!({}))).await;
    assert_eq!(start.status(), StatusCode::OK);
    let signed = signed_answer(&signer, &json_body(start).await, 1);
    let approval = format!("Shomei {}", URL_SAFE_NO_PAD.encode(signed.to_string()));
    let deploy = || {
        request("/api/deploy?env=staging")
            .method(Method::POST)
            .header(AUTHORIZATION, &approval)
            .body(Body::empty())
            .unwrap()
    };
    let approved = send(&router, deploy()).await;
    assert_eq!(approved.status(), StatusCode::OK);
    assert_eq!(approved.headers()[CACHE_CONTROL], "private, no-store");
    assert_eq!(
        approved.into_body().collect().await.unwrap().to_bytes(),
        "POST /api/deploy?env=staging"
    );
    assert_eq!(
        send(&router, deploy()).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let mut counter = 1;
    let mut signed_for = async |start: Value, sent: Method, path: &str| {
        let start = send(&router, post_json("/_shomei/api/auth/start", start)).await;
        assert_eq!(start.status(), StatusCode::OK);
        counter += 1;
        let signed = signed_answer(&signer, &json_body(start).await, counter);
        let approval = format!("Shomei {}", URL_SAFE_NO_PAD.encode(signed.to_string()));
        let request = request(path).method(sent).header(AUTHORIZATION, approval);
        send(&router, request.body(Body::empty()).unwrap()).await
    };
    let deploy = "https://localhost:8443/api/deploy?env=prod";
    let bound = |url: &str, method: &str| json!({ "http_destination": url, "http_method": method });
    for (sent, path) in [
        (Method::POST, "/api/deploy?env=staging"),
        (Method::POST, "/api/deploy"),
        (Method::POST, "/"),
        (Method::DELETE, "/api/deploy?env=prod"),
    ] {
        let refused = signed_for(bound(deploy, "POST"), sent, path).await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
    let exact = signed_for(bound(deploy, "POST"), Method::POST, "/api/deploy?env=prod").await;
    assert_eq!(exact.status(), StatusCode::OK);
    let home = "https://localhost:8443/";
    // A public path opens no session, whatever the approval covers.
    let site = signed_for(json!({ "http_destination": home }), Method::GET, "/").await;
    assert_eq!(site.status(), StatusCode::OK);
    assert!(!site.headers().contains_key(SET_COOKIE));
    let exact = signed_for(bound(home, "GET"), Method::GET, "/").await;
    assert_eq!(exact.status(), StatusCode::OK);
    assert!(!exact.headers().contains_key(SET_COOKIE));
    for invalid in [
        json!({ "http_method": "POST" }),
        json!({ "http_destination": "https://localhost:8443/", "http_method": "CONNECT" }),
        json!({ "http_destination": "https://localhost:8443/", "http_method": "no method" }),
    ] {
        let start = send(&router, post_json("/_shomei/api/auth/start", invalid)).await;
        assert_eq!(start.status(), StatusCode::BAD_REQUEST);
    }
    server.abort();
}

#[tokio::test]
async fn upstream_timeout_restarts_while_an_upload_makes_progress() {
    let window = Duration::from_millis(100);
    let reply = || tokio::time::sleep(Duration::from_millis(350));
    let sent = Arc::new(AtomicU64::new(0));
    assert!(response_head(reply(), &sent, window).await.is_none());

    let trickle = sent.clone();
    let upload = tokio::spawn(async move {
        loop {
            trickle.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    assert!(response_head(reply(), &sent, window).await.is_none());
    upload.abort();

    let steady = sent.clone();
    let upload = tokio::spawn(async move {
        loop {
            steady.fetch_add(MIN_UPLOAD_PROGRESS, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    assert!(response_head(reply(), &sent, window).await.is_some());
    upload.abort();
}

#[tokio::test]
async fn browser_and_cli_approvals_follow_protected_path_session_ttls() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let identities = dir.path().join("identities");
    let file = dir.path().join("shomei.toml");
    let config = format!(
        r#"
        origin = "https://localhost:8443"
        hostnames = ["jobs.example.test"]
        tls_cert = "unused"
        tls_key = "unused"
        state_dir = {:?}
        identities_file = {identities:?}
        http_upstream = "http://{}"
        protected_session_ttl_seconds = 60
        protected_paths = [
          "/api/jobs",
          {{ path = "/api/jobs/production", session_ttl_seconds = 0 }},
        ]
    "#,
        dir.path(),
        upstream.local_addr().unwrap()
    );
    std::fs::write(&file, config).unwrap();
    let config = Config::load(&file).unwrap();
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &identities,
        &config.limits,
        false,
    );
    let state = state_with_auth(config, auth, None).unwrap();
    let router = routes(state.clone());
    let server = tokio::spawn(async move {
        axum::serve(
            upstream,
            Router::new().fallback(|req: Request| async move {
                assert!(!req.headers().contains_key(approval::HEADER));
                assert!(!req.headers().contains_key(COOKIE));
                axum::body::to_bytes(req.into_body(), 4096).await.unwrap()
            }),
        )
        .await
        .unwrap();
    });
    let site = "jobs.example.test:8443";
    let site_origin = "https://jobs.example.test:8443";
    let gateway = "https://localhost:8443";
    let context = |mut request: Request, origin: &str| {
        request
            .headers_mut()
            .insert(ORIGIN, HeaderValue::from_str(origin).unwrap());
        request
            .headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        request
    };
    let browser_post = |path, value| context(post_json(path, value), gateway);
    let approve = async |path: &str, counter| {
        let start = send(&router, browser_post("/_shomei/api/auth/start", json!({
            "browser_approval": { "host": site, "request": { "method": "POST", "path": path } }
        }))).await;
        assert_eq!(start.status(), StatusCode::OK);
        let start = json_body(start).await;
        // The prompt is told what a reusable approval covers, and for how long.
        let reuse = if path.starts_with("/api/jobs/production") {
            json!(null)
        } else {
            json!({ "scope": "/api/jobs", "ttl_seconds": 60 })
        };
        assert_eq!(start["reuse"], reuse);
        let signed = signed_answer(&signer, &start, counter);
        let issued = send(&router, browser_post("/_shomei/api/auth/finish", signed)).await;
        assert_eq!(issued.status(), StatusCode::OK);
        assert!(!issued.headers().contains_key(SET_COOKIE));
        json_body(issued).await
    };
    let deploy = |method: Method, host: &str, path: &str, token: &str| {
        let req = request(path)
            .method(method)
            .header(approval::HEADER, token)
            .body(Body::from("job payload"))
            .unwrap();
        let mut req = context(req, &format!("https://{host}"));
        req.headers_mut()
            .insert(HOST, HeaderValue::from_str(host).unwrap());
        req
    };

    let path = "/api/jobs/example/run";
    let mut probe = post_json(
        "/_shomei/api/auth/browser/check",
        json!({
            "request": { "method": "POST", "path": path }
        }),
    );
    probe
        .headers_mut()
        .insert(HOST, HeaderValue::from_static("jobs.example.test:8443"));
    let denied = send(&router, context(probe, gateway)).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let reusable = approve(path, 1).await;
    assert_eq!(reusable["reusable"], true);
    assert_eq!(reusable["site_origin"], site_origin);
    let token = reusable["approval"].as_str().unwrap();
    let mut probe = post_json(
        "/_shomei/api/auth/browser/check",
        json!({
            "request": { "method": "POST", "path": path }, "approval": token
        }),
    );
    probe
        .headers_mut()
        .insert(HOST, HeaderValue::from_static("jobs.example.test:8443"));
    let ready = send(&router, context(probe, site_origin)).await;
    assert_eq!(ready.status(), StatusCode::OK);
    let ready = json_body(ready).await;
    assert_eq!(ready["ready"], true);
    assert_eq!(
        ready["reuse"],
        json!({ "scope": "/api/jobs", "ttl_seconds": 60 })
    );

    for path in [path, "/api/jobs/another/run"] {
        let res = send(&router, deploy(Method::POST, site, path, token)).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.into_body().collect().await.unwrap().to_bytes(),
            "job payload"
        );
    }
    for (method, host, path) in [
        (Method::GET, site, path),
        (Method::POST, "localhost:8443", path),
        (Method::POST, site, "/api/jobs/production"),
        (Method::POST, site, "/api/jobs/%2e/production"),
    ] {
        assert_eq!(
            send(&router, deploy(method, host, path, token))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let mut raw = deploy(Method::POST, site, path, token);
    raw.headers_mut().remove("sec-fetch-site");
    assert_eq!(send(&router, raw).await.status(), StatusCode::UNAUTHORIZED);

    let production = "/api/jobs/production?region=eu";
    let one_use = approve(production, 2).await;
    assert_eq!(one_use["reusable"], false);
    let one_use = one_use["approval"].as_str().unwrap();
    assert_eq!(
        send(
            &router,
            deploy(
                Method::POST,
                site,
                "/api/jobs/production?region=us",
                one_use
            )
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&router, deploy(Method::POST, site, production, one_use))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(&router, deploy(Method::POST, site, production, one_use))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let start = send(&router, post_json("/_shomei/api/auth/start", json!({}))).await;
    let signed = signed_answer(&signer, &json_body(start).await, 3);
    let assertion = format!("Shomei {}", URL_SAFE_NO_PAD.encode(signed.to_string()));
    let cli = || {
        request(production)
            .method(Method::POST)
            .header(AUTHORIZATION, &assertion)
            .body(Body::from("job payload"))
            .unwrap()
    };
    let approved = send(&router, cli()).await;
    assert_eq!(approved.status(), StatusCode::OK);
    assert!(!approved.headers().contains_key(SET_COOKIE));
    assert_eq!(
        send(&router, cli()).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let start = send(
        &router,
        post_json(
            "/_shomei/api/auth/start",
            json!({ "http_destination": format!("{site_origin}{path}") }),
        ),
    )
    .await;
    assert_eq!(start.status(), StatusCode::OK);
    let signed = signed_answer(&signer, &json_body(start).await, 4);
    let assertion = format!("Shomei {}", URL_SAFE_NO_PAD.encode(signed.to_string()));
    let cli_request = |method: Method, host: &str, path: &str| {
        let mut req = request(path).method(method);
        req.headers_mut()
            .unwrap()
            .insert(HOST, HeaderValue::from_str(host).unwrap());
        req
    };
    let approved = send(
        &router,
        cli_request(Method::POST, site, path)
            .header(AUTHORIZATION, assertion)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(approved.status(), StatusCode::OK);
    let set_cookie = approved.headers()[SET_COOKIE].to_str().unwrap();
    assert!(set_cookie.starts_with("__Host-shomei-action-"));
    assert!(set_cookie.contains("Max-Age=60"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie = set_cookie.split_once(';').unwrap().0;
    let use_cookie = |method, host, path| {
        cli_request(method, host, path)
            .header(COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };
    for path in [path, "/api/jobs/another/run"] {
        let response = send(&router, use_cookie(Method::POST, site, path)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(SET_COOKIE));
    }
    for (method, host, path) in [
        (Method::GET, site, path),
        (Method::POST, "localhost:8443", path),
        (Method::POST, site, production),
        (Method::POST, site, "/api/jobs/%2e/production"),
    ] {
        assert_eq!(
            send(&router, use_cookie(method, host, path)).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let mut cross_origin = context(use_cookie(Method::POST, site, path), gateway);
    cross_origin
        .headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("same-site"));
    assert_eq!(
        send(&router, cross_origin).await.status(),
        StatusCode::UNAUTHORIZED
    );

    std::fs::write(identities, "").unwrap();
    assert!(state.auth.reload().unwrap());
    assert_eq!(
        send(&router, deploy(Method::POST, site, path, token))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&router, use_cookie(Method::POST, site, path))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    server.abort();
}

#[test]
fn upstream_requests_get_one_cookie_header_and_a_browser_style_host() {
    let mut headers = HeaderMap::new();
    for value in [
        "a=1; __Host-shomei-action-x=secret",
        "b=2",
        "__Host-shomei=s",
    ] {
        headers.append(COOKIE, HeaderValue::from_static(value));
    }
    filter_cookies(&mut headers, COOKIE);
    assert_eq!(
        headers.get_all(COOKIE).iter().collect::<Vec<_>>(),
        ["a=1; b=2"]
    );
    filter_cookies(&mut headers, COOKIE);
    assert_eq!(headers[COOKIE], "a=1; b=2");
    let mut only_sessions =
        HeaderMap::from_iter([(COOKIE, HeaderValue::from_static("__Host-shomei=s"))]);
    filter_cookies(&mut only_sessions, COOKIE);
    assert!(only_sessions.is_empty());

    let mut responses = HeaderMap::new();
    for value in [
        "__Host-shomei=blocked; Secure",
        "app=new; Path=/",
        "other=1",
    ] {
        responses.append(SET_COOKIE, HeaderValue::from_static(value));
    }
    filter_cookies(&mut responses, SET_COOKIE);
    assert_eq!(
        responses.get_all(SET_COOKIE).iter().collect::<Vec<_>>(),
        ["app=new; Path=/", "other=1"]
    );

    for (host, expected) in [
        ("app.example.com", "app.example.com"),
        ("app.example.com:8443", "app.example.com:8443"),
        ("[2001:db8::1]", "[2001:db8::1]"),
    ] {
        assert_eq!(
            forwarded_host(&Endpoint::parse(host, Some(443)).unwrap()),
            expected
        );
    }
}

#[tokio::test]
async fn routes_sites_by_authority_and_keeps_their_approvals_separate() {
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = format!(
        r#"
        origin = "https://localhost:8443"
        tls_cert = "unused"
        tls_key = "unused"
        state_dir = {:?}
        identities_file = {:?}
        hostnames = ["app.example.test"]
        forwarding = true

        [scopes.web]
        cidrs = ["127.0.0.1/32"]
        ports = [443]

        [[http_upstreams]]
        hostname = "app.example.test"
        upstream = "http://{}"
        protected_paths = ["/api/deploy"]

        [[http_upstreams]]
        hostname = "app.example.test:9447"
        upstream = "http://{}"
    "#,
        dir.path(),
        dir.path().join("identities"),
        public.local_addr().unwrap(),
        private.local_addr().unwrap()
    );
    let config_file = dir.path().join("shomei.toml");
    std::fs::write(&config_file, config).unwrap();
    let mut config = Config::load(&config_file).unwrap();
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &config.identities_file,
        &config.limits,
        false,
    );
    let gateway = Arc::new(
        forward::Gateway::new(
            std::mem::take(&mut config.tcp),
            std::mem::take(&mut config.scopes),
            16,
        )
        .unwrap(),
    );
    let state = state_with_auth(config, auth, Some(gateway)).unwrap();
    let router = routes(state.clone());
    let servers = [(public, "public"), (private, "private")].map(|(listener, name)| {
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().fallback(move |req: Request| async move {
                    format!("{name} {} {}", req.method(), req.uri())
                }),
            )
            .await
            .unwrap();
        })
    });
    let hosted = |host: &str, path: &str| {
        http::Request::builder()
            .uri(path)
            .header(HOST, host)
            .extension(Peer("127.0.0.1".parse().unwrap()))
    };
    let public_host = "app.example.test:8443";
    let private_host = "app.example.test:9447";
    let payload = "https://app.example.test:8443/api/deploy";
    let resp = send(
        &router,
        hosted(public_host, "/status").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "public GET /status"
    );
    let worker = hosted(public_host, "/sw.js").header("service-worker", "script");
    let worker = send(&router, worker.body(Body::empty()).unwrap()).await;
    assert_eq!(worker.status(), StatusCode::OK);
    let worker = hosted(public_host, "/_shomei/approval.js").header("service-worker", "script");
    let worker = send(&router, worker.body(Body::empty()).unwrap()).await;
    assert_eq!(worker.status(), StatusCode::FORBIDDEN);
    let resp = send(
        &router,
        hosted(public_host, payload).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = send(
        &router,
        hosted(private_host, "/status?q=1")
            .header(ACCEPT, "text/html")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let login = url::Url::parse(resp.headers()[LOCATION].to_str().unwrap()).unwrap();
    assert!(
        login
            .as_str()
            .starts_with("https://localhost:8443/_shomei/login?app=")
    );
    let (_, sign_in_state) = login.query_pairs().find(|(key, _)| key == "state").unwrap();
    let login_cookie = resp.headers()[SET_COOKIE].to_str().unwrap();
    let login_cookie = login_cookie.split_once(';').unwrap().0.to_owned();

    let start = async |body, counter| {
        let response = send(&router, post_json("/_shomei/api/auth/start", body)).await;
        assert_eq!(response.status(), StatusCode::OK);
        signed_answer(&signer, &json_body(response).await, counter)
    };
    let reverse = start(json!({ "http_destination": payload }), 1).await;
    let approval = format!("Shomei {}", URL_SAFE_NO_PAD.encode(reverse.to_string()));
    let crossed = send(
        &router,
        hosted(private_host, "/status")
            .header(AUTHORIZATION, approval)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(crossed.status(), StatusCode::UNAUTHORIZED);

    let action = start(json!({ "http_destination": payload }), 2).await;
    let approval = format!("Shomei {}", URL_SAFE_NO_PAD.encode(action.to_string()));
    let resp = send(
        &router,
        hosted(public_host, "/api/deploy")
            .method(Method::POST)
            .header(AUTHORIZATION, approval)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "public POST /api/deploy"
    );

    let login = start(
        json!({ "browser_login": {
            "app": private_host, "next": "/status?q=1", "state": sign_in_state
        } }),
        3,
    )
    .await;
    let response = send(&router, post_json("/_shomei/api/auth/finish", login)).await;
    let reply = json_body(response).await;
    let target = url::Url::parse(reply["redirect"].as_str().unwrap()).unwrap();
    assert_eq!(target.port(), Some(9447));
    let path = &target[url::Position::BeforePath..];
    assert_eq!(
        send(
            &router,
            hosted(public_host, path)
                .header(COOKIE, &login_cookie)
                .body(Body::empty())
                .unwrap()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let complete = send(
        &router,
        hosted(private_host, path)
            .header(COOKIE, &login_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(complete.headers()[LOCATION], "/status?q=1");
    let cookie = complete.headers()[SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let resp = send(
        &router,
        hosted(private_host, "/status?q=1")
            .header(COOKIE, cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "private GET /status?q=1"
    );
    assert_eq!(
        send(
            &router,
            hosted(private_host, path).body(Body::empty()).unwrap()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (identity, roots) = server_fixture();
    let incoming_tls = identity.http1_server().unwrap();
    let tls = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let proxy = tokio::spawn(async move {
        let (socket, peer) = listener.accept().await.unwrap();
        super::serve(
            socket,
            peer,
            incoming_tls,
            router,
            state,
            Capacity::new(16, 100),
        )
        .await;
    });
    let server_name = ServerName::try_from("localhost").unwrap();
    let encrypted = tls
        .connect(server_name.clone(), TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(encrypted))
        .await
        .unwrap();
    tokio::spawn(connection.with_upgrades());
    let response = client
        .send_request(
            hyper::Request::builder()
                .method(Method::CONNECT)
                .uri(Uri::builder().authority(public_host).build().unwrap())
                .header(HOST, public_host)
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let inner = tls
        .connect(
            server_name,
            TokioIo::new(hyper::upgrade::on(response).await.unwrap()),
        )
        .await
        .unwrap();
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(inner))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    for (host, path, status) in [
        (public_host, "/status", StatusCode::OK),
        (public_host, "/api/deploy", StatusCode::UNAUTHORIZED),
        (private_host, "/status", StatusCode::MISDIRECTED_REQUEST),
    ] {
        let response = client
            .send_request(
                hyper::Request::get(path)
                    .header(HOST, host)
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        response.into_body().collect().await.unwrap();
    }
    connection.abort();
    proxy.abort();
    for server in servers {
        server.abort();
    }
}

#[tokio::test]
async fn a_browser_sign_in_completes_only_in_the_browser_that_began_it() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let identities = dir.path().join("identities");
    let file = dir.path().join("shomei.toml");
    let config = format!(
        r#"
        origin = "https://localhost:8443"
        tls_cert = "unused"
        tls_key = "unused"
        state_dir = {:?}
        identities_file = {identities:?}
        http_upstream = "http://{addr}"

        [[http_upstreams]]
        hostname = "app.example.test"
        upstream = "http://{addr}"
        user_header = "X-User"
    "#,
        dir.path(),
        addr = upstream.local_addr().unwrap()
    );
    std::fs::write(&file, config).unwrap();
    let config = Config::load(&file).unwrap();
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &identities,
        &config.limits,
        false,
    );
    let state = state_with_auth(config, auth, None).unwrap();
    name_key(&state, &identities, Some("bob@example.test"));
    let router = routes(state);
    let server = tokio::spawn(async move {
        axum::serve(
            upstream,
            Router::new().fallback(|request: Request| async move {
                let header = |name| {
                    request
                        .headers()
                        .get(name)
                        .map_or("-", |value| value.to_str().unwrap())
                        .to_owned()
                };
                (
                    AppendHeaders([
                        (
                            SET_COOKIE,
                            "__Host-shomei-login-8443=planted; Path=/; Secure",
                        ),
                        (SET_COOKIE, "app=new"),
                    ]),
                    format!("{}|{}", header("x-user"), header("cookie")),
                )
            }),
        )
        .await
        .unwrap();
    });
    let site = "app.example.test:8443";
    let hosted = |path: &str| {
        http::Request::builder()
            .uri(path)
            .header(HOST, site)
            .extension(Peer("127.0.0.1".parse().unwrap()))
    };
    // A browser that begins a sign-in on the site gets a cookie there, and
    // the login page on the gateway origin gets its hash.
    let begin = async |path: &str| {
        let response = send(
            &router,
            hosted(path)
                .header(ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = response.headers()[SET_COOKIE].to_str().unwrap();
        assert!(cookie.starts_with("__Host-shomei-login-8443="), "{cookie}");
        assert!(cookie.ends_with("; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Lax"));
        let login = url::Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap();
        assert_eq!(
            login.origin().ascii_serialization(),
            "https://localhost:8443"
        );
        let page = request(&login[url::Position::BeforePath..]);
        let page = send(&router, page.body(Body::empty()).unwrap()).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert!(!page.headers().contains_key(SET_COOKIE));
        let query: HashMap<String, String> = login.query_pairs().into_owned().collect();
        (cookie.split_once(';').unwrap().0.to_owned(), query)
    };
    let ticket = async |query: &HashMap<String, String>, counter| {
        let body = json!({ "browser_login": {
            "app": query["app"], "next": query["next"], "state": query["state"]
        } });
        let start = send(&router, post_json("/_shomei/api/auth/start", body)).await;
        assert_eq!(start.status(), StatusCode::OK);
        let answer = signed_answer(&signer, &json_body(start).await, counter);
        let finish = send(&router, post_json("/_shomei/api/auth/finish", answer)).await;
        let redirect = json_body(finish).await["redirect"]
            .as_str()
            .unwrap()
            .to_owned();
        let redirect = url::Url::parse(&redirect).unwrap();
        assert_eq!(redirect.host_str(), Some("app.example.test"));
        redirect[url::Position::BeforePath..].to_owned()
    };
    let complete = async |path: &str, cookie: Option<&str>| {
        let mut request = hosted(path);
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, cookie);
        }
        send(&router, request.body(Body::empty()).unwrap()).await
    };

    let (mine, query) = begin("/dashboard?x=1").await;
    assert_eq!(query["app"], site);
    assert_eq!(query["next"], "/dashboard?x=1");
    let (theirs, other) = begin("/").await;
    assert_ne!(query["state"], other["state"]);
    for body in [
        json!({ "browser_login": { "app": site, "next": "/" } }),
        json!({ "browser_login": { "app": site, "next": "/", "state": "abc" } }),
    ] {
        let start = send(&router, post_json("/_shomei/api/auth/start", body)).await;
        assert_eq!(start.status(), StatusCode::BAD_REQUEST);
    }

    // Someone else's ticket is refused in this browser, and refusing it
    // leaves it for the browser that began that sign-in.
    let path = ticket(&query, 1).await;
    let second = ticket(&other, 2).await;
    for (path, cookie) in [
        (&path, None),
        (&path, Some(theirs.as_str())),
        (&path, Some("__Host-shomei-login-8443=forged")),
        (&second, Some(mine.as_str())),
    ] {
        let refused = complete(path, cookie).await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        assert!(!refused.headers().contains_key(SET_COOKIE));
        assert_eq!(json_body(refused).await["error"], "invalid login ticket");
    }
    let done = complete(&path, Some(&format!("app=1; {mine}"))).await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(done.headers()[LOCATION], "/dashboard?x=1");
    let cookies: Vec<_> = done
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(cookies.len(), 2);
    assert_eq!(
        cookies[1],
        "__Host-shomei-login-8443=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
    );
    let session = cookies[0].split_once(';').unwrap().0.to_owned();
    assert!(session.starts_with("__Host-shomei-8443="));
    let spent = complete(&path, Some(&mine)).await;
    assert_eq!(spent.status(), StatusCode::UNAUTHORIZED);
    let theirs_done = complete(&second, Some(&theirs)).await;
    assert_eq!(theirs_done.status(), StatusCode::SEE_OTHER);

    // The upstream sees who signed in and none of the gateway's cookies, and
    // cannot set the login cookie itself.
    let page = hosted("/dashboard?x=1").header(COOKIE, format!("app=1; {session}; {mine}"));
    let page = send(&router, page.body(Body::empty()).unwrap()).await;
    let cookies: Vec<_> = page.headers().get_all(SET_COOKIE).iter().collect();
    assert_eq!(cookies, ["app=new"]);
    assert_eq!(seen(page).await, "bob@example.test|app=1");

    // A login link on the gateway origin with no state goes round through
    // the site, which gives the browser its cookie.
    let link = request("/_shomei/login?app=app.example.test%3A8443&next=%2Fx");
    let link = send(&router, link.body(Body::empty()).unwrap()).await;
    assert_eq!(link.status(), StatusCode::SEE_OTHER);
    assert!(!link.headers().contains_key(SET_COOKIE));
    let back = url::Url::parse(link.headers()[LOCATION].to_str().unwrap()).unwrap();
    assert_eq!(
        back.as_str(),
        "https://app.example.test:8443/_shomei/login?next=%2Fx"
    );
    let (cookie, query) = begin(&back[url::Position::BeforePath..]).await;
    assert_eq!(query["next"], "/x");
    let path = ticket(&query, 3).await;
    let done = complete(&path, Some(&cookie)).await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(done.headers()[LOCATION], "/x");

    // The gateway origin signs in on its own page, which needs no ticket: a
    // link that names it as the site is sent there without the name.
    let own = request("/_shomei/login?app=localhost%3A8443&next=%2Fy");
    let own = send(&router, own.body(Body::empty()).unwrap()).await;
    assert_eq!(own.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        own.headers()[LOCATION],
        "https://localhost:8443/_shomei/login?next=%2Fy"
    );
    let html = request("/y").header(ACCEPT, "text/html");
    let redirect = send(&router, html.body(Body::empty()).unwrap()).await;
    assert_eq!(redirect.headers()[LOCATION], "/_shomei/login?next=%2Fy");
    assert!(!redirect.headers().contains_key(SET_COOKIE));
    let page = request("/_shomei/login?next=%2Fy").body(Body::empty());
    let page = send(&router, page.unwrap()).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(!page.headers().contains_key(SET_COOKIE));
    let start = send(&router, post_json("/_shomei/api/auth/start", json!({}))).await;
    let answer = signed_answer(&signer, &json_body(start).await, 4);
    let finish = send(&router, post_json("/_shomei/api/auth/finish", answer)).await;
    assert_eq!(finish.status(), StatusCode::OK);
    let session = shomei_cookie(&finish);
    assert!(session.starts_with("__Host-shomei="));
    let page = request("/y").header(COOKIE, session);
    let page = send(&router, page.body(Body::empty()).unwrap()).await;
    assert_eq!(seen(page).await, "-|-");
    server.abort();
}

#[tokio::test]
async fn tailscale_approval_is_single_use_and_bound_to_the_calling_device() {
    const LOCAL: &str = "fd7a:115c:a1e0::51";
    const OTHER: &str = "fd7a:115c:a1e0::52";
    const TARGET: &str = "deploy.example.ts.net";
    const START: &str = "/_shomei/api/auth/tailscale/start";
    const FINISH: &str = "/_shomei/api/auth/tailscale/finish";
    let dir = tempfile::Builder::new()
        .prefix("shomei-")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = dir.path().join("tailscale.sock");
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "test-secret\n").unwrap();
    let local = UnixListener::bind(&socket).unwrap();
    let local_server = tokio::spawn(async move {
        while let Ok((connection, _)) = local.accept().await {
            tokio::spawn(async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(connection), service_fn(|request: hyper::Request<Incoming>| async move {
                        assert_eq!(request.headers()[HOST], "local-tailscaled.sock");
                        assert_eq!(request.uri().path(), "/localapi/v0/whois");
                        let query = request.uri().query().unwrap();
                        let (id, address) = match query {
                            "addr=fd7a%3A115c%3Aa1e0%3A%3A51" => ("nFirst", format!("{LOCAL}/128")),
                            "addr=fd7a%3A115c%3Aa1e0%3A%3A52" => ("nSecond", format!("{OTHER}/128")),
                            _ => panic!("unexpected WhoIs query {query}"),
                        };
                        let body = json!({"Node": { "StableID": id, "Addresses": [address], "User": 123 }, "UserProfile": { "ID": 123, "LoginName": "Alice@example.test" }});
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(Bytes::from(body.to_string()))))
                    }))
                    .await
                    .unwrap();
            });
        }
    });
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_origin = format!("http://{}", api_listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let (writes, mut written) = tokio::sync::mpsc::unbounded_channel();
    let revoked = Arc::new(AtomicBool::new(false));
    let token_requests = Arc::new(AtomicUsize::new(0));
    let api_revoked = revoked.clone();
    let api_token_requests = token_requests.clone();
    let api_server = tokio::spawn(async move {
        let api = Router::new()
            .route("/api/v2/oauth/token", post(move |body: String| async move {
                assert_eq!(body, "grant_type=client_credentials&client_id=test-client&client_secret=test-secret&scope=devices%3Aposture_attributes");
                let sequence = api_token_requests.fetch_add(1, Ordering::SeqCst) + 1;
                Json(json!({ "access_token": format!("test-token-{sequence}"), "expires_in": 3600 }))
            }))
            .route("/api/v2/device/nFirst/attributes/custom:shomei_ssh", post(move |headers: HeaderMap, Json(body): Json<Value>| async move {
                let token = headers[AUTHORIZATION].to_str().unwrap();
                if token == "Bearer test-token-1" && api_revoked.load(Ordering::SeqCst) {
                    return StatusCode::UNAUTHORIZED;
                }
                assert!(matches!(token, "Bearer test-token-1" | "Bearer test-token-2"));
                writes.send(body).unwrap();
                StatusCode::NO_CONTENT
            }));
        axum::serve(api_listener, api).await.unwrap();
    });
    let config = Config {
        origin: "https://localhost:8443".parse().unwrap(),
        https_bind: "100.64.0.1:8443".parse().unwrap(),
        tls_cert: "unused".into(),
        tls_key: "unused".into(),
        state_dir: dir.path().into(),
        identities_file: dir.path().join("identities.json"),
        allow_yubikey_4: false,
        allow_older_yubikey_5: false,
        http_upstream: None,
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
        session_ttl_seconds: 60,
        // User names are matched as written, so this is not `alice`'s entry.
        user_ttls: [(
            "ALICE@example.test".to_owned(),
            UserTtl {
                tailscale_ssh_ttl_seconds: Some(60),
                ..Default::default()
            },
        )]
        .into(),
        user_ttls_file: None,
        tcp: TcpConfig::default(),
        tailscale_ssh: Some(TailscaleSshConfig {
            target: None,
            posture_attribute: "custom:shomei_ssh".into(),
            oauth_client_id: "test-client".into(),
            oauth_client_secret_file: secret,
            socket,
            ttl_seconds: 300,
        }),
        ui: Default::default(),
        limits: crate::config::Limits {
            pending_per_ip: 1,
            ..Default::default()
        },
    };
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &config.identities_file,
        &config.limits,
        false,
    );
    let mut state = state_with_auth(config, auth, None).unwrap();
    Arc::get_mut(&mut state)
        .unwrap()
        .tailscale
        .as_mut()
        .unwrap()
        .use_test_api(api_origin);
    let identities = dir.path().join("identities.json");
    name_key(&state, &identities, Some("alice@example.test"));
    let router = routes(state.clone());
    let send_as = |path, body, ip: &str| {
        let mut request = post_json(path, body);
        request.extensions_mut().insert(Peer(ip.parse().unwrap()));
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static(LOCAL));
        send(&router, request)
    };
    let begin = || send_as(START, json!({ "target": TARGET }), LOCAL);

    assert_eq!(
        send_as(START, json!({ "target": TARGET }), "127.0.0.1")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_as(START, json!({ "target": "other.example.org" }), LOCAL)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    assert_eq!(
        send_as(START, json!({ "target": "other.example.ts.net" }), OTHER)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        send_as(START, json!({ "target": TARGET }), OTHER)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let start = begin().await;
    assert_eq!(start.status(), StatusCode::OK);
    let answer = signed_answer(&signer, &json_body(start).await, 1);
    assert_eq!(
        send_as(FINISH, answer, OTHER).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let mut invalid = signed_answer(&signer, &json_body(begin().await).await, 2);
    invalid["credential"]["response"]["signature"] = json!("AA");
    assert_eq!(
        send_as(FINISH, invalid, LOCAL).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(written.try_recv().is_err());

    let answer = signed_answer(&signer, &json_body(begin().await).await, 3);
    let now = crate::tls::unix_seconds().unwrap();
    let approved = send_as(FINISH, answer.clone(), LOCAL).await;
    assert_eq!(approved.status(), StatusCode::OK);
    assert!(!approved.headers().contains_key(SET_COOKIE));
    let expiry = json_body(approved).await["expires_at"].as_u64().unwrap();
    assert!((now + 300..=now + 305).contains(&expiry));
    let update = written.try_recv().unwrap();
    assert_eq!(update["value"], true);
    let expected = time::OffsetDateTime::from_unix_timestamp(expiry.try_into().unwrap())
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    assert!(
        update["expiry"]
            .as_str()
            .unwrap()
            .starts_with(&expected[..19])
    );
    assert_eq!(
        send_as(FINISH, answer, LOCAL).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(written.try_recv().is_err());
    assert_eq!(token_requests.load(Ordering::SeqCst), 1);

    revoked.store(true, Ordering::SeqCst);
    let answer = signed_answer(&signer, &json_body(begin().await).await, 4);
    let refused = send_as(FINISH, answer, LOCAL).await;
    assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        json_body(refused).await["error"],
        "Tailscale API did not accept the approval, so approve again"
    );
    assert!(written.try_recv().is_err());
    assert_eq!(token_requests.load(Ordering::SeqCst), 1);

    // A caller that names no host asks for the same approval.
    let untargeted = send_as(START, json!({}), LOCAL).await;
    let answer = signed_answer(&signer, &json_body(untargeted).await, 5);
    assert_eq!(
        send_as(FINISH, answer, LOCAL).await.status(),
        StatusCode::OK
    );
    assert!(written.try_recv().is_ok());
    assert_eq!(token_requests.load(Ordering::SeqCst), 2);

    // People approve their own devices: a key whose allowlist entry names
    // someone else, or no one, does not approve this one.
    for (user, counter) in [(Some("bob@example.test"), 6), (None, 7)] {
        name_key(&state, &identities, user);
        let answer = signed_answer(&signer, &json_body(begin().await).await, counter);
        assert_eq!(
            send_as(FINISH, answer, LOCAL).await.status(),
            StatusCode::FORBIDDEN
        );
        assert!(written.try_recv().is_err());
    }
    name_key(&state, &identities, Some("alice@example.test"));

    // An approval given on another device goes to the device that asked.
    const REMOTE: &str = "/_shomei/api/auth/tailscale/remote";
    let ask = |tailscale: Value| {
        json!({
            "credential": signer.credential(),
            "identity": signer.identity(),
            "tailscale": tailscale,
        })
    };
    let spend = |opened: &Value| json!({ "token": remote_token(opened)["Shomei ".len()..] });
    assert_eq!(
        send_as(REMOTE_START, ask(json!({})), "127.0.0.1")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let elsewhere = ask(json!({ "target": "other.example.org" }));
    assert_eq!(
        send_as(REMOTE_START, elsewhere, LOCAL).await.status(),
        StatusCode::FORBIDDEN
    );
    let mut mixed = ask(json!({}));
    mixed["http_destination"] = json!("https://localhost:8443/");
    assert_eq!(
        send_as(REMOTE_START, mixed, LOCAL).await.status(),
        StatusCode::BAD_REQUEST
    );

    let opened = json_body(send_as(REMOTE_START, ask(json!({})), LOCAL).await).await;
    let link = json!({ "approval": opened["approval"] });
    let shown = json_body(send_as("/_shomei/api/auth/remote/check", link, OTHER).await).await;
    assert_eq!(
        shown["request"],
        "SSH over Tailscale from the device that asked"
    );
    // An IPv6 caller is shown by its address, not by the /64 it is counted by.
    assert_eq!(shown["requested_from"], LOCAL);
    assert_eq!(
        send_as(REMOTE, spend(&opened), LOCAL).await.status(),
        StatusCode::UNAUTHORIZED
    );
    approve_link(&router, &signer, &opened["approval"], 8).await;
    // Another device cannot collect it, and trying spends it.
    assert_eq!(
        send_as(REMOTE, spend(&opened), OTHER).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_as(REMOTE, spend(&opened), LOCAL).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(written.try_recv().is_err());

    let targeted = ask(json!({ "target": TARGET }));
    let opened = json_body(send_as(REMOTE_START, targeted, LOCAL).await).await;
    approve_link(&router, &signer, &opened["approval"], 9).await;
    let now = crate::tls::unix_seconds().unwrap();
    let approved = send_as(REMOTE, spend(&opened), LOCAL).await;
    assert_eq!(approved.status(), StatusCode::OK);
    let expiry = json_body(approved).await["expires_at"].as_u64().unwrap();
    assert!((now + 300..=now + 305).contains(&expiry));
    assert_eq!(written.try_recv().unwrap()["value"], true);
    assert_eq!(
        send_as(REMOTE, spend(&opened), LOCAL).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(written.try_recv().is_err());

    // A user with a lifetime of their own is approved for that long.
    name_key(&state, &identities, Some("ALICE@example.test"));
    let answer = signed_answer(&signer, &json_body(begin().await).await, 10);
    let now = crate::tls::unix_seconds().unwrap();
    let approved = send_as(FINISH, answer, LOCAL).await;
    assert_eq!(approved.status(), StatusCode::OK);
    let expiry = json_body(approved).await["expires_at"].as_u64().unwrap();
    assert!((now + 60..=now + 65).contains(&expiry));
    assert_eq!(written.try_recv().unwrap()["value"], true);
    api_server.abort();
    local_server.abort();
}

#[tokio::test]
async fn tailscale_approval_rejects_the_gateway_and_bounds_api_calls() {
    const LOCAL: &str = "fd7a:115c:a1e0::51";
    const GATEWAY: &str = "100.64.0.1";
    const TARGET: &str = "deploy.example.ts.net";
    const START: &str = "/_shomei/api/auth/tailscale/start";
    const FINISH: &str = "/_shomei/api/auth/tailscale/finish";
    let dir = tempfile::Builder::new()
        .prefix("shomei-")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = dir.path().join("tailscale.sock");
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "test-secret\n").unwrap();
    let local = UnixListener::bind(&socket).unwrap();
    let local_server = tokio::spawn(async move {
        while let Ok((connection, _)) = local.accept().await {
            tokio::spawn(async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(connection), service_fn(|request: hyper::Request<Incoming>| async move {
                        // The gateway node is user-owned, so only the peer check refuses it.
                        let (id, address) = match request.uri().query().unwrap() {
                            "addr=fd7a%3A115c%3Aa1e0%3A%3A51" => ("nFirst", format!("{LOCAL}/128")),
                            "addr=100.64.0.1" => ("nGateway", format!("{GATEWAY}/32")),
                            query => panic!("unexpected WhoIs query {query}"),
                        };
                        let body = json!({"Node": { "StableID": id, "Addresses": [address], "User": 123 }, "UserProfile": { "ID": 123, "LoginName": "Alice@example.test" }});
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(Bytes::from(body.to_string()))))
                    }))
                    .await
                    .unwrap();
            });
        }
    });
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_origin = format!("http://{}", api_listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let (writes, mut written) = tokio::sync::mpsc::unbounded_channel();
    let stall_token = Arc::new(AtomicBool::new(false));
    let refuse_token = Arc::new(AtomicBool::new(false));
    let stall_posture = Arc::new(AtomicBool::new(false));
    let token_requests = Arc::new(AtomicUsize::new(0));
    let (api_stall_token, api_refuse_token, api_stall_posture, api_token_requests) = (
        stall_token.clone(),
        refuse_token.clone(),
        stall_posture.clone(),
        token_requests.clone(),
    );
    let api_server = tokio::spawn(async move {
        let api = Router::new()
            .route(
                "/api/v2/oauth/token",
                post(move || async move {
                    if api_stall_token.load(Ordering::SeqCst) {
                        std::future::pending::<()>().await;
                    }
                    if api_refuse_token.load(Ordering::SeqCst) {
                        return (StatusCode::UNAUTHORIZED, "invalid client secret").into_response();
                    }
                    let sequence = api_token_requests.fetch_add(1, Ordering::SeqCst) + 1;
                    Json(json!({ "access_token": format!("test-token-{sequence}"), "expires_in": 3600 }))
                        .into_response()
                }),
            )
            .route(
                "/api/v2/device/nFirst/attributes/custom:shomei_ssh",
                post(move |Json(body): Json<Value>| async move {
                    if api_stall_posture.load(Ordering::SeqCst) {
                        std::future::pending::<()>().await;
                    }
                    writes.send(body).unwrap();
                    StatusCode::NO_CONTENT
                }),
            );
        axum::serve(api_listener, api).await.unwrap();
    });
    let config = Config {
        origin: "https://localhost:8443".parse().unwrap(),
        https_bind: format!("{GATEWAY}:8443").parse().unwrap(),
        tls_cert: "unused".into(),
        tls_key: "unused".into(),
        state_dir: dir.path().into(),
        identities_file: dir.path().join("identities.json"),
        allow_yubikey_4: false,
        allow_older_yubikey_5: false,
        http_upstream: None,
        forwarding: true,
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
        session_ttl_seconds: 60,
        user_ttls: Default::default(),
        user_ttls_file: None,
        tcp: TcpConfig::default(),
        tailscale_ssh: Some(TailscaleSshConfig {
            target: Some(TARGET.into()),
            posture_attribute: "custom:shomei_ssh".into(),
            oauth_client_id: "test-client".into(),
            oauth_client_secret_file: secret,
            socket,
            ttl_seconds: 300,
        }),
        limits: Default::default(),
        ui: Default::default(),
    };
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &config.identities_file,
        &config.limits,
        false,
    );
    let mut state = state_with_auth(config, auth, None).unwrap();
    let tailscale = Arc::get_mut(&mut state)
        .unwrap()
        .tailscale
        .as_mut()
        .unwrap();
    tailscale.use_test_api(api_origin);
    tailscale.set_api_timeout(Duration::from_millis(200));
    name_key(
        &state,
        &dir.path().join("identities.json"),
        Some("alice@example.test"),
    );
    let router = routes(state.clone());
    let send_as = |path, body, ip: &str| {
        let mut request = post_json(path, body);
        request.extensions_mut().insert(Peer(ip.parse().unwrap()));
        send(&router, request)
    };
    let begin = || send_as(START, json!({ "target": TARGET }), LOCAL);

    let requests = &state.tailscale.as_ref().unwrap().requests;
    let slots = requests
        .try_acquire_many(requests.available_permits().try_into().unwrap())
        .unwrap();
    for peer in ["127.0.0.1", GATEWAY] {
        assert_eq!(
            send_as(START, json!({ "target": TARGET }), peer)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(begin().await.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(slots);

    assert_eq!(
        send_as(START, json!({ "target": TARGET }), GATEWAY)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let answer = signed_answer(&signer, &json_body(begin().await).await, 1);
    assert_eq!(
        send_as(FINISH, answer, GATEWAY).await.status(),
        StatusCode::FORBIDDEN
    );

    for target in ["deploy.example.ts.net.", "Deploy.Example.ts.net"] {
        assert_eq!(
            send_as(START, json!({ "target": target }), LOCAL)
                .await
                .status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        send_as(START, json!({ "target": "other.example.ts.net." }), LOCAL)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    stall_token.store(true, Ordering::SeqCst);
    for counter in [2, 3] {
        let answer = signed_answer(&signer, &json_body(begin().await).await, counter);
        let response = send_as(FINISH, answer, LOCAL).await;
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(
            json_body(response).await["error"]
                .as_str()
                .unwrap()
                .contains("may or may not have taken effect")
        );
    }
    stall_token.store(false, Ordering::SeqCst);

    // A refusal by the API spends the approval and says so, without the
    // API's own answer.
    refuse_token.store(true, Ordering::SeqCst);
    let answer = signed_answer(&signer, &json_body(begin().await).await, 4);
    let refused = send_as(FINISH, answer.clone(), LOCAL).await;
    assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        json_body(refused).await["error"],
        "Tailscale API did not accept the approval, so approve again"
    );
    refuse_token.store(false, Ordering::SeqCst);
    assert_eq!(
        send_as(FINISH, answer, LOCAL).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(written.try_recv().is_err());
    assert_eq!(token_requests.load(Ordering::SeqCst), 0);

    stall_posture.store(true, Ordering::SeqCst);
    let answer = signed_answer(&signer, &json_body(begin().await).await, 5);
    assert_eq!(
        send_as(FINISH, answer, LOCAL).await.status(),
        StatusCode::GATEWAY_TIMEOUT
    );
    assert_eq!(token_requests.load(Ordering::SeqCst), 1);
    stall_posture.store(false, Ordering::SeqCst);

    let answer = signed_answer(&signer, &json_body(begin().await).await, 6);
    assert_eq!(
        send_as(FINISH, answer, LOCAL).await.status(),
        StatusCode::OK
    );
    assert_eq!(written.try_recv().unwrap()["value"], true);
    assert!(written.try_recv().is_err());
    assert_eq!(token_requests.load(Ordering::SeqCst), 1);
    api_server.abort();
    local_server.abort();
}

async fn approves_one_request(u2f: bool) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let identities_file = dir.path().join("identities.json");
    let config = Config {
        origin: "https://localhost:8443".parse().unwrap(),
        https_bind: "127.0.0.1:0".parse().unwrap(),
        tls_cert: "unused".into(),
        tls_key: "unused".into(),
        state_dir: dir.path().into(),
        identities_file: identities_file.clone(),
        allow_yubikey_4: u2f,
        allow_older_yubikey_5: false,
        http_upstream: Some(
            format!("http://{}", upstream.local_addr().unwrap())
                .parse()
                .unwrap(),
        ),
        forwarding: true,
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
        session_ttl_seconds: 60,
        user_ttls: Default::default(),
        user_ttls_file: None,
        tcp: TcpConfig::default(),
        tailscale_ssh: None,
        limits: Default::default(),
        ui: Default::default(),
    };
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &identities_file,
        &config.limits,
        u2f,
    );
    let forward = Arc::new(
        crate::forward::Gateway::new(
            TcpConfig {
                upstream: Some("ssh-fixture:2222".into()),
                ssh_host: Some("deploy".into()),
                public_port: Some(9553),
                cert_ttl_seconds: 120,
                ..Default::default()
            },
            toml::from_str(
                r#"
            [api]
            cidrs = ["10.1.0.0/16"]
            ports = [443]
            [fleet]
            cidrs = ["10.2.0.0/16"]
            ports = [22]
        "#,
            )
            .unwrap(),
            16,
        )
        .unwrap(),
    );
    let state = state_with_auth(config, auth, Some(forward)).unwrap();
    let router = routes(state.clone());
    let server = tokio::spawn(async move {
        let upstream_app = Router::new().fallback(|request: Request| async move {
            match *request.method() {
                Method::POST => assert_eq!(request.uri(), "/deploy?q=1"),
                Method::GET => assert_eq!(request.uri(), "/status"),
                _ => panic!("unexpected upstream request"),
            }
            assert_eq!(request.headers()[COOKIE], "app=123");
            assert_eq!(request.headers()["x-forwarded-proto"], "https");
            assert_eq!(request.headers()["x-forwarded-host"], "localhost:8443");
            assert!(!request.headers().contains_key("x-forwarded-for"));
            assert!(!request.headers().contains_key("x-local"));
            if let Some(value) = request.headers().get(AUTHORIZATION) {
                assert_eq!(value, "Bearer app");
            }
            let body = axum::body::to_bytes(request.into_body(), 1024)
                .await
                .unwrap();
            (
                [
                    (SET_COOKIE, "__Host-shomei=blocked; Secure"),
                    (SET_COOKIE, "app=new"),
                ],
                body,
            )
        });
        axum::serve(upstream, upstream_app).await.unwrap();
    });

    let denied = send(&router, request("/deploy").body(Body::empty()).unwrap()).await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    let redirect = send(
        &router,
        request("/deploy?q=1")
            .header(ACCEPT, "text/html")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(redirect.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        redirect.headers()[LOCATION],
        "/_shomei/login?next=%2Fdeploy%3Fq%3D1"
    );
    let external = send(
        &router,
        request("/_shomei/api/auth/start")
            .method(Method::POST)
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, "https://elsewhere.example")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(external.status(), StatusCode::FORBIDDEN);
    let account = send(
        &router,
        post_json("/_shomei/api/auth/start", json!({"account":"other"})),
    )
    .await;
    assert_eq!(account.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let login = send(
        &router,
        request("/_shomei/login").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let html = login.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&html).unwrap();
    assert!(html.contains("Tap your YubiKey to continue."));
    assert!(!html.contains("<button"));

    let approval_script = send(
        &router,
        request("/_shomei/webauthn.js").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(approval_script.status(), StatusCode::OK);
    assert_eq!(
        approval_script.headers()[CONTENT_TYPE],
        "text/javascript; charset=utf-8"
    );
    let page = send(
        &router,
        request("/_shomei/action").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(page.status(), StatusCode::NOT_FOUND);

    let start = send(&router, post_json("/_shomei/api/auth/start", json!({}))).await;
    assert_eq!(start.status(), StatusCode::OK);
    let assertion = signed_answer(&signer, &json_body(start).await, 1);
    let signature = format!(
        "Shomei {}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&assertion).unwrap())
    );
    let deploy = || {
        request("/deploy?q=1")
            .method(Method::POST)
            .header(CONNECTION, "keep-alive, x-local")
            .header("x-local", "hop")
            .header("x-forwarded-for", "127.0.0.1")
    };
    let allowed = send(
        &router,
        deploy()
            .header(AUTHORIZATION, &signature)
            .header(COOKIE, "app=123")
            .body(Body::from("hello"))
            .unwrap(),
    )
    .await;
    assert_eq!(allowed.status(), StatusCode::OK);
    let cookies: Vec<_> = allowed
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert!(cookies.contains(&"app=new"));
    assert_eq!(cookies.len(), 2);
    let session = cookies
        .iter()
        .find(|value| value.starts_with("__Host-shomei="))
        .unwrap();
    assert!(session.contains("Max-Age=60"));
    assert!(session.contains("HttpOnly"));
    let cookie = session.split_once(';').unwrap().0.to_owned();
    assert_eq!(
        axum::body::to_bytes(allowed.into_body(), 1024)
            .await
            .unwrap(),
        "hello"
    );

    let replay = send(
        &router,
        deploy()
            .header(AUTHORIZATION, &signature)
            .header(COOKIE, "app=123")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let cookie_only = send(
        &router,
        deploy()
            .header(COOKIE, format!("app=123; {cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(cookie_only.status(), StatusCode::OK);
    let bad_framing = send(
        &router,
        request("/deploy")
            .header(COOKIE, &cookie)
            .header(CONNECTION, "content-length")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(bad_framing.status(), StatusCode::BAD_REQUEST);
    let reuse = || {
        request("/status")
            .header(COOKIE, format!("app=123; {cookie}"))
            .header(AUTHORIZATION, "Bearer app")
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(send(&router, reuse()).await.status(), StatusCode::OK);

    let params = CertificateParams::default();
    let csr = params
        .serialize_request(&KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap())
        .unwrap()
        .pem()
        .unwrap();
    let unlisted = send(
        &router,
        post_json(
            "/_shomei/api/auth/start",
            json!({
                "client_csr_pem": csr, "tcp_target": "other"
            }),
        ),
    )
    .await;
    assert_eq!(unlisted.status(), StatusCode::FORBIDDEN);
    let start = send(
        &router,
        post_json(
            "/_shomei/api/auth/start",
            json!({
                "client_csr_pem": csr, "tcp_target": "deploy"
            }),
        ),
    )
    .await;
    assert_eq!(start.status(), StatusCode::OK);
    let answer = signed_answer(&signer, &json_body(start).await, 2);
    let issued = send(&router, post_json("/_shomei/api/auth/finish", answer)).await;
    assert_eq!(issued.status(), StatusCode::OK);
    let certificate = json_body(issued).await;
    assert_eq!(certificate["tcp_endpoint"], "localhost:9553");
    assert!(
        certificate["certificate_pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );

    let ambiguous = send(
        &router,
        post_json("/_shomei/api/auth/start", json!({ "forward": true })),
    )
    .await;
    assert_eq!(ambiguous.status(), StatusCode::BAD_REQUEST);

    for (scope, expected) in [
        ("unknown", StatusCode::FORBIDDEN),
        ("fleet", StatusCode::OK),
    ] {
        let start = send(
            &router,
            post_json(
                "/_shomei/api/auth/start",
                json!({ "client_csr_pem": csr, "forward_scope": scope }),
            ),
        )
        .await;
        assert_eq!(start.status(), expected);
        if expected == StatusCode::OK {
            let answer = signed_answer(&signer, &json_body(start).await, 3);
            let issued = send(&router, post_json("/_shomei/api/auth/finish", answer)).await;
            assert_eq!(issued.status(), StatusCode::OK);
            assert!(!issued.headers().contains_key(SET_COOKIE));
            let certificate = json_body(issued).await;
            assert_eq!(certificate["forward_endpoint"], "localhost:9553");
            let leaf = CertificateDer::from_pem_slice(
                certificate["certificate_pem"].as_str().unwrap().as_bytes(),
            )
            .unwrap();
            assert_eq!(crate::tls::client_grant(&leaf).unwrap().1, 1);
        }
    }

    let browser = |mut request: Request, header: usize| {
        let (name, value) = [
            (ORIGIN, "https://localhost:8443"),
            (HeaderName::from_static("sec-fetch-site"), "same-origin"),
        ][header]
            .clone();
        request
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
        request
    };
    let cli_only = async |response: Response| {
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let error = json_body(response).await["error"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(error.contains("command line"), "{error}");
    };
    for body in [
        json!({ "forward": true }),
        json!({ "forward_scope": "fleet" }),
        json!({ "client_csr_pem": csr, "forward_scope": "fleet" }),
        json!({ "client_csr_pem": csr, "tcp_target": "deploy" }),
        json!({ "client_csr_pem": csr }),
        json!({ "http_destination": "https://localhost:8443/status" }),
    ] {
        for header in 0..2 {
            let start = browser(post_json("/_shomei/api/auth/start", body.clone()), header);
            cli_only(send(&router, start).await).await;
        }
    }
    let site_login = browser(post_json("/_shomei/api/auth/start", json!({})), 0);
    assert_eq!(send(&router, site_login).await.status(), StatusCode::OK);
    let start = post_json(
        "/_shomei/api/auth/start",
        json!({ "client_csr_pem": csr, "forward_scope": "fleet" }),
    );
    let start = send(&router, start).await;
    let answer = signed_answer(&signer, &json_body(start).await, 40);
    let finish = browser(post_json("/_shomei/api/auth/finish", answer), 0);
    cli_only(send(&router, finish).await).await;

    std::fs::write(identities_file, "").unwrap();
    assert!(state.auth.reload().unwrap());
    assert_eq!(
        send(&router, reuse()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    server.abort();
}

fn request(path: &str) -> http::request::Builder {
    http::Request::builder()
        .uri(path)
        .header(HOST, "localhost:8443")
        .extension(Peer("127.0.0.1".parse().unwrap()))
}

fn post_json(path: &str, body: Value) -> Request {
    request(path)
        .method(Method::POST)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn send(router: &Router, request: Request) -> Response {
    router.clone().oneshot(request).await.unwrap()
}

async fn json_body(response: Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 32 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

fn signed_answer(signer: &TestSigner, start: &Value, counter: u32) -> Value {
    let challenge = URL_SAFE_NO_PAD
        .decode(start["publicKey"]["challenge"].as_str().unwrap())
        .unwrap();
    json!({ "challenge_id": start["challenge_id"], "credential": signer.sign(&challenge, counter) })
}

/// A gateway in front of an upstream that answers with the two identity
/// headers it received, as `user|roles`, with `-` for a missing one. It
/// lists the received header names that hold an underscore in `x-underscored`.
async fn identity_gateway(
    site: &str,
) -> (
    Arc<App>,
    Router,
    TestSigner,
    std::path::PathBuf,
    tempfile::TempDir,
) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let identities = dir.path().join("identities");
    let file = dir.path().join("shomei.toml");
    // A site that reads its roles from a file has no table of its own.
    let roles = if site.contains("user_headers_file") {
        ""
    } else {
        "[user_headers.\"alice@example.test\"]\nX-Roles = \"admin,user\""
    };
    let config = format!(
        r#"
        origin = "https://localhost:8443"
        tls_cert = "unused"
        tls_key = "unused"
        state_dir = {:?}
        identities_file = {identities:?}
        http_upstream = "http://{}"
        user_header = "X-User"
        {site}
        {roles}
    "#,
        dir.path(),
        upstream.local_addr().unwrap()
    );
    std::fs::write(&file, config).unwrap();
    let config = Config::load(&file).unwrap();
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &identities,
        &config.limits,
        false,
    );
    let state = state_with_auth(config, auth, None).unwrap();
    tokio::spawn(async move {
        axum::serve(
            upstream,
            Router::new().fallback(|request: Request| async move {
                let header = |name| {
                    let mut values = request.headers().get_all(name).iter();
                    let value = values.next().map_or("-", |value| value.to_str().unwrap());
                    assert!(values.next().is_none());
                    value.to_owned()
                };
                let mut underscored: Vec<_> = request
                    .headers()
                    .keys()
                    .map(HeaderName::as_str)
                    .filter(|name| name.contains('_'))
                    .collect();
                underscored.sort_unstable();
                (
                    [("x-underscored", underscored.join(","))],
                    format!("{}|{}", header("x-user"), header("x-roles")),
                )
            }),
        )
        .await
        .unwrap();
    });
    (state.clone(), routes(state), signer, identities, dir)
}

/// Names `user` as the holder of the test key, or nobody.
fn name_key(state: &App, identities: &std::path::Path, user: Option<&str>) {
    let entry = std::fs::read_to_string(identities).unwrap();
    let token = entry.trim().rsplit("::").next().unwrap();
    let entry = match user {
        Some(user) => format!("{user}::{token}\n"),
        None => format!("{token}\n"),
    };
    std::fs::write(identities, entry).unwrap();
    assert!(state.auth.reload().unwrap());
}

/// A request that claims to be someone else in both identity headers.
fn spoofed(path: &str) -> http::request::Builder {
    request(path)
        .header("x-user", "mallory@example.test")
        .header("X-Roles", "admin")
}

async fn seen(response: Response) -> String {
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

async fn sign_in(router: &Router, signer: &TestSigner, counter: u32) -> String {
    let start = send(router, post_json("/_shomei/api/auth/start", json!({}))).await;
    assert_eq!(start.status(), StatusCode::OK);
    let signed = signed_answer(signer, &json_body(start).await, counter);
    format!(
        "Shomei {}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&signed).unwrap())
    )
}

fn shomei_cookie(response: &Response) -> String {
    let cookie = response.headers()[SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("__Host-shomei"));
    cookie.split_once(';').unwrap().0.to_owned()
}

#[tokio::test]
async fn the_upstream_learns_who_signed_in_and_no_one_can_claim_to_be_them() {
    let (state, router, signer, identities, _dir) = identity_gateway("").await;
    name_key(&state, &identities, Some("alice@example.test"));

    let anonymous = send(&router, spoofed("/").body(Body::empty()).unwrap()).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let assertion = sign_in(&router, &signer, 1).await;
    let signed = spoofed("/").header(AUTHORIZATION, assertion);
    let signed = send(&router, signed.body(Body::empty()).unwrap()).await;
    let session = shomei_cookie(&signed);
    assert_eq!(seen(signed).await, "alice@example.test|admin,user");
    let reuse = || spoofed("/").header(COOKIE, &session).body(Body::empty());
    let reused = send(&router, reuse().unwrap()).await;
    assert_eq!(seen(reused).await, "alice@example.test|admin,user");

    // The key changes hands: the session of its former holder ends, and
    // the new holder has no roles here.
    name_key(&state, &identities, Some("bob@example.test"));
    let stale = send(&router, reuse().unwrap()).await;
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);
    let assertion = sign_in(&router, &signer, 2).await;
    let signed = spoofed("/").header(AUTHORIZATION, assertion);
    let signed = send(&router, signed.body(Body::empty()).unwrap()).await;
    assert_eq!(seen(signed).await, "bob@example.test|-");

    // A key that names no one still signs in, as nobody.
    name_key(&state, &identities, None);
    let assertion = sign_in(&router, &signer, 3).await;
    let signed = spoofed("/").header(AUTHORIZATION, assertion);
    let signed = send(&router, signed.body(Body::empty()).unwrap()).await;
    let session = shomei_cookie(&signed);
    assert_eq!(seen(signed).await, "-|-");
    let reused = spoofed("/").header(COOKIE, session);
    let reused = send(&router, reused.body(Body::empty()).unwrap()).await;
    assert_eq!(seen(reused).await, "-|-");
}

#[tokio::test]
async fn a_protected_path_names_its_approver_and_a_public_path_names_no_one() {
    let site = r#"protected_paths = ["/deploy"]
        protected_session_ttl_seconds = 60"#;
    let (state, router, signer, identities, _dir) = identity_gateway(site).await;
    name_key(&state, &identities, Some("alice@example.test"));

    let public = send(&router, spoofed("/status").body(Body::empty()).unwrap()).await;
    assert_eq!(seen(public).await, "-|-");
    let deploy = || spoofed("/deploy").method(Method::POST);
    let denied = send(&router, deploy().body(Body::empty()).unwrap()).await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let assertion = sign_in(&router, &signer, 1).await;
    let approved = deploy().header(AUTHORIZATION, assertion);
    let approved = send(&router, approved.body(Body::empty()).unwrap()).await;
    let approval = shomei_cookie(&approved);
    assert_eq!(seen(approved).await, "alice@example.test|admin,user");
    let reused = deploy().header(COOKIE, &approval);
    let reused = send(&router, reused.body(Body::empty()).unwrap()).await;
    assert_eq!(seen(reused).await, "alice@example.test|admin,user");
    // The approval covers the deploy, not who the caller is elsewhere.
    let public = spoofed("/status").header(COOKIE, approval);
    let public = send(&router, public.body(Body::empty()).unwrap()).await;
    assert_eq!(seen(public).await, "-|-");
}

#[tokio::test]
async fn an_approval_sent_to_a_public_path_names_no_one_and_opens_no_session() {
    let (state, router, signer, identities, _dir) =
        identity_gateway(r#"protected_paths = ["/deploy"]"#).await;
    name_key(&state, &identities, Some("alice@example.test"));

    let assertion = sign_in(&router, &signer, 1).await;
    let signed = || {
        let request = spoofed("/status").header(AUTHORIZATION, &assertion);
        request.body(Body::empty()).unwrap()
    };
    let public = send(&router, signed()).await;
    assert!(!public.headers().contains_key(SET_COOKIE));
    assert_eq!(seen(public).await, "-|-");
    // The assertion is spent all the same.
    let again = send(&router, signed()).await;
    assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
}

/// The claims of [`spoofed`] spelled with underscores, which stacks that turn
/// header names into CGI variables read as the dashed names, and one header
/// with an underscore that the gateway has no reason to remove.
fn underscored(path: &str) -> http::request::Builder {
    request(path)
        .header("X_User", "mallory@example.test")
        .header("x_roles", "admin")
        .header("X-Forwarded_User", "mallory@example.test")
        .header("x_forwarded_host", "elsewhere.example.test")
        .header("x_trace_id", "1")
}

/// The header names with an underscore that reached the upstream.
fn arrived(response: &Response) -> &str {
    response.headers()["x-underscored"].to_str().unwrap()
}

#[tokio::test]
async fn identity_headers_spelled_with_underscores_do_not_reach_the_upstream() {
    let (state, router, signer, identities, _dir) = identity_gateway("").await;
    name_key(&state, &identities, Some("alice@example.test"));

    let assertion = sign_in(&router, &signer, 1).await;
    let signed = underscored("/").header(AUTHORIZATION, assertion);
    let signed = send(&router, signed.body(Body::empty()).unwrap()).await;
    let session = shomei_cookie(&signed);
    assert_eq!(arrived(&signed), "x_trace_id");
    assert_eq!(seen(signed).await, "alice@example.test|admin,user");
    let reused = underscored("/").header(COOKIE, session);
    let reused = send(&router, reused.body(Body::empty()).unwrap()).await;
    assert_eq!(arrived(&reused), "x_trace_id");
    assert_eq!(seen(reused).await, "alice@example.test|admin,user");
}

#[test]
fn user_headers_named_with_underscores_drop_their_dashed_spellings() {
    let table = toml::from_str("[\"alice@example.test\"]\nX_Roles = \"admin\"").unwrap();
    let identity = UserHeaders::parse(Some("X_User"), &table, None)
        .unwrap()
        .unwrap();
    let mut headers = HeaderMap::new();
    for name in ["x-user", "x-roles", "x-trace-id"] {
        headers.insert(name, HeaderValue::from_static("mallory@example.test"));
    }
    identity.apply(&mut headers, None);
    assert_eq!(headers.keys().collect::<Vec<_>>(), ["x-trace-id"]);
}

#[tokio::test]
async fn a_protected_site_drops_underscored_identity_and_method_headers() {
    let (state, router, signer, identities, _dir) =
        identity_gateway(r#"protected_paths = ["/deploy"]"#).await;
    name_key(&state, &identities, Some("alice@example.test"));
    let overridden = |path| {
        underscored(path)
            .header("x_http_method_override", "GET")
            .header("X-Method_Override", "GET")
    };

    let public = send(&router, overridden("/status").body(Body::empty()).unwrap()).await;
    assert_eq!(arrived(&public), "x_trace_id");
    assert_eq!(seen(public).await, "-|-");

    let assertion = sign_in(&router, &signer, 1).await;
    let approved = overridden("/deploy")
        .method(Method::POST)
        .header(AUTHORIZATION, assertion);
    let approved = send(&router, approved.body(Body::empty()).unwrap()).await;
    assert_eq!(arrived(&approved), "x_trace_id");
    assert_eq!(seen(approved).await, "alice@example.test|admin,user");
}

#[tokio::test]
async fn user_headers_follow_their_file_without_a_restart() {
    let roles_dir = tempfile::tempdir().unwrap();
    let roles = roles_dir.path().join("roles.toml");
    let write = |contents: &str| std::fs::write(&roles, contents).unwrap();
    write("[\"alice@example.test\"]\nX-Roles = \"user\"\n");
    let site = format!("user_headers_file = {roles:?}");
    let (state, router, signer, identities, _dir) = identity_gateway(&site).await;
    name_key(&state, &identities, Some("alice@example.test"));
    let tables = state.user_header_files();
    assert_eq!(tables.len(), 1);
    let table = &tables[0];

    let assertion = sign_in(&router, &signer, 1).await;
    let signed = spoofed("/").header(AUTHORIZATION, assertion);
    let signed = send(&router, signed.body(Body::empty()).unwrap()).await;
    let session = shomei_cookie(&signed);
    assert_eq!(seen(signed).await, "alice@example.test|user");
    let as_alice = async || {
        let request = spoofed("/").header(COOKIE, &session);
        seen(send(&router, request.body(Body::empty()).unwrap()).await).await
    };

    // New roles reach a session that is already open.
    assert!(!table.reload().unwrap());
    write("[\"alice@example.test\"]\nX-Roles = \"admin,user\"\n");
    assert!(table.reload().unwrap());
    assert_eq!(as_alice().await, "alice@example.test|admin,user");

    // A file that does not parse, or that takes a reserved header, changes nothing.
    for broken in [
        "[\"alice@example.test\"\n",
        "[\"alice@example.test\"]\nCookie = \"a=b\"\n",
    ] {
        write(broken);
        assert!(table.reload().is_err());
        assert_eq!(as_alice().await, "alice@example.test|admin,user");
    }

    // A header that leaves the file is still not the client's to set.
    write("[\"bob@example.test\"]\nX-Other = \"1\"\n");
    assert!(table.reload().unwrap());
    assert_eq!(as_alice().await, "alice@example.test|-");
    std::fs::remove_file(&roles).unwrap();
    assert!(table.reload().unwrap());
    assert_eq!(as_alice().await, "alice@example.test|-");
}

/// A command line that says which key it holds gets a challenge for that
/// key's holder. `auth::tests` covers which keys that is.
#[tokio::test]
async fn a_sign_in_that_names_its_key_is_challenged_for_that_key() {
    let (_state, router, signer, _identities, _dir) = identity_gateway("").await;
    let stranger = URL_SAFE_NO_PAD.encode([7; 32]);
    for start in [
        "/_shomei/api/auth/start",
        "/_shomei/api/auth/tailscale/start",
    ] {
        let named = json!({ "credential": signer.credential() });
        let started = send(&router, post_json(start, named)).await;
        if start.ends_with("tailscale/start") {
            // This gateway approves no Tailscale SSH; the field is still read.
            assert_eq!(started.status(), StatusCode::NOT_FOUND);
            continue;
        }
        assert_eq!(started.status(), StatusCode::OK);
        let started = json_body(started).await;
        let allowed = started["publicKey"]["allowCredentials"].as_array().unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0]["id"], signer.credential());
        let signed = signed_answer(&signer, &started, 1);
        let finished = send(&router, post_json("/_shomei/api/auth/finish", signed)).await;
        assert_eq!(finished.status(), StatusCode::OK);

        // A key that is not enrolled is refused like an empty allowlist.
        let unknown = send(&router, post_json(start, json!({ "credential": stranger }))).await;
        assert_eq!(unknown.status(), StatusCode::FORBIDDEN);
    }
}

/// The sign-in page can say whose keys it wants, by the key the browser last
/// used or by user name, for a browser that takes only so many at a time.
#[tokio::test]
async fn a_browser_sign_in_that_names_its_key_or_user_is_challenged_for_that_person() {
    let (state, router, signer, identities, _dir) = identity_gateway("").await;
    name_key(&state, &identities, Some("alice@example.test"));
    let sign_in_state = URL_SAFE_NO_PAD.encode([3; 32]);
    let sign_in = json!({ "app": "localhost:8443", "next": "/", "state": sign_in_state });
    let start = |who: Value| {
        let mut body = json!({ "browser_login": sign_in });
        body.as_object_mut()
            .unwrap()
            .extend(who.as_object().unwrap().clone());
        send(
            &router,
            from_gateway_page(post_json("/_shomei/api/auth/start", body)),
        )
    };
    for who in [
        json!({ "credential": signer.credential() }),
        json!({ "user": "alice@example.test" }),
        json!({ "user": "Alice@Example.test" }),
        // The key wins when both are sent.
        json!({ "credential": signer.credential(), "user": "nobody" }),
    ] {
        let started = start(who).await;
        assert_eq!(started.status(), StatusCode::OK);
        let started = json_body(started).await;
        let allowed = started["publicKey"]["allowCredentials"].as_array().unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0]["id"], signer.credential());
    }
    for who in [
        json!({ "user": "bob@example.test" }),
        json!({ "credential": URL_SAFE_NO_PAD.encode([7; 32]) }),
    ] {
        let refused = start(who).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(refused).await["error"], "No YubiKey is enrolled");
    }
}

fn from_gateway_page(mut request: Request) -> Request {
    let headers = request.headers_mut();
    headers.insert(ORIGIN, HeaderValue::from_static("https://localhost:8443"));
    headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    request
}

const REMOTE_START: &str = "/_shomei/api/auth/remote/start";
const REMOTE_STATUS: &str = "/_shomei/api/auth/remote/status";

async fn approve_link(router: &Router, signer: &TestSigner, code: &Value, counter: u32) {
    let challenge = json!({ "remote_approval": code });
    let started = send(
        router,
        from_gateway_page(post_json("/_shomei/api/auth/start", challenge)),
    )
    .await;
    assert_eq!(started.status(), StatusCode::OK);
    let started = json_body(started).await;
    let allowed = started["publicKey"]["allowCredentials"].as_array().unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["id"], signer.credential());
    let signed = signed_answer(signer, &started, counter);
    let approved = send(
        router,
        from_gateway_page(post_json("/_shomei/api/auth/finish", signed)),
    )
    .await;
    assert_eq!(approved.status(), StatusCode::OK);
    assert!(!approved.headers().contains_key(SET_COOKIE));
    assert_eq!(json_body(approved).await, json!({ "approved": true }));
}

fn remote_token(opened: &Value) -> String {
    format!(
        "Shomei {}.{}",
        opened["approval"].as_str().unwrap(),
        opened["secret"].as_str().unwrap()
    )
}

#[tokio::test]
async fn an_approval_given_on_another_device_is_spent_like_a_signature() {
    let (state, router, signer, identities, _dir) = identity_gateway("").await;
    name_key(&state, &identities, Some("alice@example.test"));
    let status = async |request: Request| send(&router, request).await.status();
    let ask = json!({ "credential": signer.credential(), "identity": signer.identity() });

    assert_eq!(
        status(from_gateway_page(post_json(REMOTE_START, ask.clone()))).await,
        StatusCode::FORBIDDEN
    );
    let stranger = json!({ "credential": URL_SAFE_NO_PAD.encode([7; 32]) });
    assert_eq!(
        status(post_json(REMOTE_START, stranger)).await,
        StatusCode::FORBIDDEN
    );

    let opened = json_body(send(&router, post_json(REMOTE_START, ask)).await).await;
    let code = opened["approval"].as_str().unwrap();
    assert_eq!(
        opened["url"],
        format!("https://localhost:8443/_shomei/approve/{code}")
    );
    assert_eq!(code.len(), 43);
    assert_eq!(opened["check"].as_str().unwrap().len(), 9);
    let page = request(&format!("/_shomei/approve/{code}"));
    let page = send(&router, page.body(Body::empty()).unwrap()).await;
    assert_eq!(page.status(), StatusCode::OK);
    // The page that opened the link keeps no handle on the approval window.
    assert_eq!(page.headers()["cross-origin-opener-policy"], "same-origin");
    let details = from_gateway_page(post_json(
        "/_shomei/api/auth/remote/check",
        json!({ "approval": code }),
    ));
    assert_eq!(
        json_body(send(&router, details).await).await,
        json!({
            "site": "https://localhost:8443",
            "request": null,
            "requested_from": "127.0.0.1",
            "check": opened["check"],
            "approved": false,
        })
    );

    let poll =
        |secret: &Value| post_json(REMOTE_STATUS, json!({ "approval": code, "secret": secret }));
    assert_eq!(
        json_body(send(&router, poll(&opened["secret"])).await).await,
        json!({ "approved": false })
    );
    let asked = std::time::Instant::now();
    assert_eq!(status(poll(&json!("guess"))).await, StatusCode::NOT_FOUND);
    let missing = request("/_shomei/approve/missing")
        .body(Body::empty())
        .unwrap();
    assert_eq!(status(missing).await, StatusCode::NOT_FOUND);
    let unknown = from_gateway_page(post_json(
        "/_shomei/api/auth/remote/check",
        json!({ "approval": "missing" }),
    ));
    assert_eq!(status(unknown).await, StatusCode::NOT_FOUND);
    assert!(asked.elapsed() >= Duration::from_millis(300));
    let token = remote_token(&opened);
    let early = spoofed("/").header(AUTHORIZATION, &token);
    assert_eq!(
        status(early.body(Body::empty()).unwrap()).await,
        StatusCode::UNAUTHORIZED
    );

    let challenge = json!({ "remote_approval": code });
    assert_eq!(
        status(post_json("/_shomei/api/auth/start", challenge.clone())).await,
        StatusCode::FORBIDDEN
    );
    approve_link(&router, &signer, &opened["approval"], 1).await;
    assert_eq!(
        status(from_gateway_page(post_json(
            "/_shomei/api/auth/start",
            challenge
        )))
        .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status(from_gateway_page(poll(&opened["secret"]))).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        json_body(send(&router, poll(&opened["secret"])).await).await,
        json!({ "approved": true })
    );

    let approved = spoofed("/").header(AUTHORIZATION, &token);
    let approved = send(&router, approved.body(Body::empty()).unwrap()).await;
    let session = shomei_cookie(&approved);
    assert_eq!(seen(approved).await, "alice@example.test|admin,user");
    let again = spoofed("/").header(AUTHORIZATION, &token);
    assert_eq!(
        status(again.body(Body::empty()).unwrap()).await,
        StatusCode::UNAUTHORIZED
    );
    let signed_in = spoofed("/").header(COOKIE, session);
    let signed_in = send(&router, signed_in.body(Body::empty()).unwrap()).await;
    assert_eq!(seen(signed_in).await, "alice@example.test|admin,user");
}

/// Only a machine that holds a key's public identity opens a link in its
/// name, and a request replaces only the one before it from the same client.
#[tokio::test]
async fn a_remote_approval_needs_the_keys_identity_and_no_one_else_can_cancel_it() {
    const HOME: &str = "2001:db8:0:1::10";
    const AWAY: &str = "2001:db8:0:2::20";
    const THIRD: &str = "2001:db8:0:3::30";
    let (state, router, signer, identities, _dir) =
        identity_gateway("[limits]\npending_per_ip = 1").await;
    name_key(&state, &identities, Some("alice@example.test"));
    let start_from = async |ip: &str, ask: Value| {
        let mut request = post_json(REMOTE_START, ask);
        request.extensions_mut().insert(Peer(ip.parse().unwrap()));
        send(&router, request).await
    };
    let ask = json!({ "credential": signer.credential(), "identity": signer.identity() });
    let pending = async |opened: &Value| {
        let link = json!({ "approval": opened["approval"] });
        let check = post_json("/_shomei/api/auth/remote/check", link);
        let check = send(&router, from_gateway_page(check)).await;
        (check.status() == StatusCode::OK).then_some(json_body(check).await)
    };

    // The credential ID, which a challenge lists, is not enough: a missing,
    // wrong or other key's proof is refused as if the key were not enrolled.
    let stranger =
        json!({ "credential": URL_SAFE_NO_PAD.encode([7; 32]), "identity": signer.identity() });
    let unknown = start_from(HOME, stranger).await;
    assert_eq!(unknown.status(), StatusCode::FORBIDDEN);
    let unknown = json_body(unknown).await;
    let origin = "https://localhost:8443".parse().unwrap();
    let other = shomei_core::testing::Fixture::new().provision(
        &origin,
        "operator",
        &shomei_core::testing::p256(),
    );
    let other = URL_SAFE_NO_PAD.encode(other.identity_proof().unwrap());
    for identity in [None, Some(URL_SAFE_NO_PAD.encode([7; 32])), Some(other)] {
        let mut guess = json!({ "credential": signer.credential() });
        if let Some(identity) = identity {
            guess["identity"] = identity.into();
        }
        let refused = start_from(HOME, guess).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(refused).await, unknown);
    }

    // A request from elsewhere leaves this one waiting, also once approved,
    // and the page shows the whole address that asked.
    let first = json_body(start_from(HOME, ask.clone()).await).await;
    assert_eq!(pending(&first).await.unwrap()["requested_from"], HOME);
    let second = json_body(start_from(AWAY, ask.clone()).await).await;
    assert!(pending(&first).await.is_some());
    approve_link(&router, &signer, &first["approval"], 1).await;
    let third = json_body(start_from(AWAY, ask.clone()).await).await;
    // Asking again from the same client replaces the request from there.
    assert!(pending(&second).await.is_none());
    assert!(pending(&third).await.is_some());
    assert_eq!(pending(&first).await.unwrap()["approved"], true);
    let collected = spoofed("/").header(AUTHORIZATION, remote_token(&first));
    let collected = send(&router, collected.body(Body::empty()).unwrap()).await;
    assert_eq!(seen(collected).await, "alice@example.test|admin,user");

    // A request refused for the per-client limit cancels nothing. THIRD
    // already waits on a link for another holder, the same key while its
    // entry named no one, so Alice's request from there is refused and her
    // link from AWAY stays.
    name_key(&state, &identities, None);
    assert_eq!(
        start_from(THIRD, ask.clone()).await.status(),
        StatusCode::OK
    );
    name_key(&state, &identities, Some("alice@example.test"));
    assert_eq!(
        start_from(THIRD, ask).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(pending(&third).await.is_some());
}

#[tokio::test]
async fn a_remote_approval_covers_protected_paths_and_single_requests() {
    let site = r#"protected_paths = ["/deploy"]
        protected_session_ttl_seconds = 60"#;
    let (state, router, signer, identities, _dir) = identity_gateway(site).await;
    name_key(&state, &identities, Some("alice@example.test"));
    let open = async |access: Value| {
        let mut ask = access;
        ask["credential"] = signer.credential().into();
        ask["identity"] = signer.identity().into();
        json_body(send(&router, post_json(REMOTE_START, ask)).await).await
    };
    let deploy = |path: &str, token: &str| {
        let request = spoofed(path).method(Method::POST);
        request.header(AUTHORIZATION, token).body(Body::empty())
    };

    let bound = json!({
        "http_destination": "https://localhost:8443/deploy?env=prod",
        "http_method": "POST",
    });
    let opened = open(bound.clone()).await;
    let details = from_gateway_page(post_json(
        "/_shomei/api/auth/remote/check",
        json!({ "approval": opened["approval"] }),
    ));
    let details = json_body(send(&router, details).await).await;
    assert_eq!(details["request"], "POST /deploy?env=prod");
    // Asking again takes the place of the request before it.
    let replaced = opened;
    let opened = open(bound.clone()).await;
    let stale = from_gateway_page(post_json(
        "/_shomei/api/auth/remote/check",
        json!({ "approval": replaced["approval"] }),
    ));
    assert_eq!(send(&router, stale).await.status(), StatusCode::NOT_FOUND);
    approve_link(&router, &signer, &opened["approval"], 1).await;
    let other = send(
        &router,
        deploy("/deploy?env=staging", &remote_token(&opened)).unwrap(),
    )
    .await;
    assert_eq!(other.status(), StatusCode::UNAUTHORIZED);

    let opened = open(bound).await;
    approve_link(&router, &signer, &opened["approval"], 2).await;
    let once = send(
        &router,
        deploy("/deploy?env=prod", &remote_token(&opened)).unwrap(),
    )
    .await;
    assert!(!once.headers().contains_key(SET_COOKIE));
    assert_eq!(seen(once).await, "alice@example.test|admin,user");

    let opened = open(json!({ "http_destination": "https://localhost:8443/" })).await;
    approve_link(&router, &signer, &opened["approval"], 3).await;
    let first = send(&router, deploy("/deploy", &remote_token(&opened)).unwrap()).await;
    let reusable = shomei_cookie(&first);
    assert_eq!(seen(first).await, "alice@example.test|admin,user");
    let reused = spoofed("/deploy")
        .method(Method::POST)
        .header(COOKIE, reusable);
    let reused = send(&router, reused.body(Body::empty()).unwrap()).await;
    assert_eq!(seen(reused).await, "alice@example.test|admin,user");

    let opened = open(json!({ "http_destination": "https://localhost:8443/" })).await;
    approve_link(&router, &signer, &opened["approval"], 4).await;
    name_key(&state, &identities, Some("bob@example.test"));
    let late = send(&router, deploy("/deploy", &remote_token(&opened)).unwrap()).await;
    assert_eq!(late.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn user_headers_cannot_take_over_headers_the_gateway_owns() {
    let load = |settings: &str| {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shomei.toml");
        let config = format!(
            r#"
            origin = "https://localhost:8443"
            tls_cert = "unused"
            tls_key = "unused"
            state_dir = "unused"
            identities_file = "unused"
            http_upstream = "http://127.0.0.1:1"
            {settings}
        "#
        );
        std::fs::write(&file, config).unwrap();
        Config::load(&file)
            .map(drop)
            .map_err(|error| format!("{error:#}"))
    };
    let roles = |user: &str, header: &str| {
        format!("user_header = \"X-User\"\n[user_headers.\"{user}\"]\n{header} = \"admin\"")
    };
    assert_eq!(load("user_header = \"X-Forwarded-User\""), Ok(()));
    assert_eq!(
        load(&roles("alice@example.test", "X-Forwarded-Roles")),
        Ok(())
    );
    let both = format!(
        "user_headers_file = \"roles.toml\"\n{}",
        roles("alice", "X-Roles")
    );
    for (settings, error) in [
        (both, "not both"),
        (
            "user_headers_file = \"roles.toml\"".to_owned(),
            "require user_header",
        ),
        ("user_header = \"Cookie\"".to_owned(), "is reserved"),
        (
            "user_header = \"X-Forwarded-Host\"".to_owned(),
            "is reserved",
        ),
        (
            "user_header = \"X_Forwarded_Host\"".to_owned(),
            "is reserved",
        ),
        (
            "user_header = \"not a header\"".to_owned(),
            "invalid user header name",
        ),
        (roles("alice@example.test", "Authorization"), "is reserved"),
        (
            roles("alice@example.test", "x-user"),
            "cannot set the user header",
        ),
        (
            roles("alice@example.test", "x_user"),
            "cannot set the user header",
        ),
        (roles("alice example", "X-Roles"), "invalid user name"),
        (
            "[user_headers.alice]\nX-Roles = \"admin\"".to_owned(),
            "require user_header",
        ),
    ] {
        let refused = load(&settings).unwrap_err();
        assert!(refused.contains(error), "{settings}: {refused}");
    }
}

#[tokio::test]
async fn idle_connections_release_handshake_and_http2_slots() {
    let (identity, roots) = server_fixture();
    let tls = identity.server(None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handshakes = Capacity::new(1, 100);
    let server = tokio::spawn(async move {
        loop {
            let (socket, peer) = listener.accept().await.unwrap();
            let (tls, handshakes) = (tls.clone(), handshakes.clone());
            tokio::spawn(async move {
                let Some(stream) = accept_tls(socket, peer.ip(), &tls, &handshakes).await else {
                    return;
                };
                let requests = AtomicU64::new(0);
                let builder = http2();
                let service = service_fn(|_: hyper::Request<Incoming>| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Empty::<Bytes>::new()))
                });
                let connection = builder.serve_connection(TokioIo::new(stream), service);
                let stalls = stall::Stalls::new();
                stall::watch(connection, &stalls, Some(&requests), |connection| {
                    connection.graceful_shutdown()
                })
                .await;
            });
        }
    });

    let _silent = TcpStream::connect(addr).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let socket = TcpStream::connect(addr).await.unwrap();
    let stream = timeout(
        Duration::from_secs(2),
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), socket),
    )
    .await
    .expect("a silent socket held the only handshake slot")
    .unwrap();

    let (_sender, connection) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let _ = timeout(Duration::from_secs(5), connection)
        .await
        .expect("an idle HTTP/2 connection kept its slot");
    server.abort();
}

#[tokio::test]
async fn a_client_address_holds_at_most_its_share_of_handshakes() {
    let (identity, roots) = server_fixture();
    let tls = identity.server(None).unwrap();
    let handshakes = Capacity::new(4, 50);
    let mut addrs = Vec::new();
    let mut servers = Vec::new();
    // Each listener stands for one client address.
    for client in ["192.0.2.1", "192.0.2.2"] {
        let client: IpAddr = client.parse().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        let (tls, handshakes) = (tls.clone(), handshakes.clone());
        servers.push(tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let (tls, handshakes) = (tls.clone(), handshakes.clone());
                tokio::spawn(async move {
                    if let Some(mut stream) = accept_tls(socket, client, &tls, &handshakes).await {
                        let _ = stream.read(&mut [0; 1]).await;
                    }
                });
            }
        }));
    }
    let settled = |available, clients| {
        let handshakes = handshakes.clone();
        async move {
            let counts = || (handshakes.available(), handshakes.clients());
            timeout(Duration::from_secs(2), async {
                while counts() != (available, clients) {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("handshake slots stayed at {:?}", counts()));
        }
    };
    let client_config = |roots| {
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    };
    let localhost = ServerName::try_from("localhost").unwrap();
    let mut hello = Vec::new();
    rustls::ClientConnection::new(client_config(roots.clone()), localhost.clone())
        .unwrap()
        .write_tls(&mut hello)
        .unwrap();
    // Sends a ClientHello and never finishes the handshake.
    let stall = async |addr| {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(&hello).await.unwrap();
        socket
    };

    let held = [stall(addrs[0]).await, stall(addrs[0]).await];
    settled(2, 1).await;
    let mut refused = stall(addrs[0]).await;
    let closed = timeout(Duration::from_secs(2), refused.read(&mut [0; 1])).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
    let socket = TcpStream::connect(addrs[1]).await.unwrap();
    let _other = timeout(
        Duration::from_secs(2),
        TlsConnector::from(client_config(roots)).connect(localhost.clone(), socket),
    )
    .await
    .expect("another address waited for a handshake slot")
    .unwrap();
    settled(2, 1).await;

    let socket = TcpStream::connect(addrs[1]).await.unwrap();
    let untrusted = TlsConnector::from(client_config(rustls::RootCertStore::empty()))
        .connect(localhost, socket)
        .await;
    assert!(untrusted.is_err());
    settled(2, 1).await;
    drop(held);
    settled(4, 0).await;
    for server in servers {
        server.abort();
    }
}

#[tokio::test]
async fn a_users_own_lifetimes_replace_the_gateways_for_sessions_and_certificates() {
    const START: &str = "/_shomei/api/auth/start";
    const FINISH: &str = "/_shomei/api/auth/finish";
    let dir = tempfile::tempdir().unwrap();
    let identities = dir.path().join("identities");
    let file = dir.path().join("shomei.toml");
    let config = format!(
        r#"
        origin = "https://localhost:8443"
        tls_cert = "unused"
        tls_key = "unused"
        state_dir = {:?}
        identities_file = {identities:?}
        http_upstream = "http://127.0.0.1:9"
        session_ttl_seconds = 60
        forwarding = true

        [tcp]
        upstream = "sshd:22"
        cert_ttl_seconds = 120

        [scopes.fleet]
        cidrs = ["10.2.0.0/16"]
        ports = [22]

        [user_ttls."alice@example.test"]
        session_ttl_seconds = 7200
        tcp_cert_ttl_seconds = 30

        [user_ttls."carol@example.test"]
        tcp_cert_ttl_seconds = 900
    "#,
        dir.path()
    );
    std::fs::write(&file, config).unwrap();
    let mut config = Config::load(&file).unwrap();
    let (auth, signer) = test_auth(
        &config.origin,
        &config.state_dir,
        &identities,
        &config.limits,
        false,
    );
    let tcp = std::mem::take(&mut config.tcp);
    let scopes = std::mem::take(&mut config.scopes);
    let gateway = Arc::new(forward::Gateway::new(tcp, scopes, 16).unwrap());
    let state = state_with_auth(config, auth, Some(gateway)).unwrap();
    let router = routes(state.clone());
    let csr = CertificateParams::default()
        .serialize_request(&KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap())
        .unwrap()
        .pem()
        .unwrap();

    let mut counter = 0;
    // (user, session lifetime, certificate lifetime)
    for (user, session, certificate) in [
        (Some("alice@example.test"), 7200, 30),
        (Some("carol@example.test"), 60, 900),
        (Some("bob@example.test"), 60, 120),
        // The table names people as the allowlist does, case included.
        (Some("Alice@example.test"), 60, 120),
        (None, 60, 120),
    ] {
        name_key(&state, &identities, user);
        let mut approve = async |body: Value| {
            counter += 1;
            let start = send(&router, post_json(START, body)).await;
            assert_eq!(start.status(), StatusCode::OK);
            let answer = signed_answer(&signer, &json_body(start).await, counter);
            let now = crate::tls::unix_seconds().unwrap();
            let finished = send(&router, post_json(FINISH, answer)).await;
            assert_eq!(finished.status(), StatusCode::OK, "{user:?}");
            let cookie = finished
                .headers()
                .get(SET_COOKIE)
                .map(|cookie| cookie.to_str().unwrap().to_owned());
            let lifetime = json_body(finished).await["expires_at"].as_u64().unwrap() - now;
            (lifetime, cookie)
        };
        // A session's clock counts whole seconds since the gateway started,
        // so it can read a second behind the wall clock.
        let lasts =
            |lifetime: u64, expected: u64| (expected - 1..=expected + 5).contains(&lifetime);

        let (lifetime, cookie) = approve(json!({})).await;
        assert!(lasts(lifetime, session), "{user:?} session {lifetime}");
        assert!(cookie.unwrap().contains(&format!("; Max-Age={session};")));
        let (lifetime, _) = approve(json!({ "forward_scope": "fleet" })).await;
        assert!(lasts(lifetime, session), "{user:?} forward {lifetime}");
        for body in [
            json!({ "client_csr_pem": csr }),
            json!({ "client_csr_pem": csr, "forward_scope": "fleet" }),
        ] {
            let (lifetime, _) = approve(body).await;
            assert!(lasts(lifetime, certificate), "{user:?} cert {lifetime}");
        }
    }
}

#[tokio::test]
async fn user_lifetimes_follow_their_file_without_a_restart() {
    let ttls_dir = tempfile::tempdir().unwrap();
    let ttls = ttls_dir.path().join("ttls.toml");
    let write = |contents: &str| std::fs::write(&ttls, contents).unwrap();
    write("[\"alice@example.test\"]\nsession_ttl_seconds = 7200\n");
    let site = format!("user_ttls_file = {ttls:?}");
    let (state, router, signer, identities, _dir) = identity_gateway(&site).await;
    name_key(&state, &identities, Some("alice@example.test"));
    let table = state.user_ttls_file().unwrap();

    let mut counter = 0;
    // The session a new sign-in gets: its cookie, and that cookie's lifetime.
    let mut sign_in = async || {
        counter += 1;
        let assertion = sign_in(&router, &signer, counter).await;
        let signed = request("/").header(AUTHORIZATION, assertion);
        let signed = send(&router, signed.body(Body::empty()).unwrap()).await;
        assert_eq!(signed.status(), StatusCode::OK);
        let cookie = signed.headers()[SET_COOKIE].to_str().unwrap();
        let lifetime = cookie.split_once("Max-Age=").unwrap().1;
        let lifetime: u64 = lifetime.split_once(';').unwrap().0.parse().unwrap();
        (shomei_cookie(&signed), lifetime)
    };
    let (session, lifetime) = sign_in().await;
    assert_eq!(lifetime, 7200);

    assert!(!table.reload().unwrap());
    write("[\"alice@example.test\"]\nsession_ttl_seconds = 90\n");
    assert!(table.reload().unwrap());
    assert_eq!(sign_in().await.1, 90);
    // A session keeps the lifetime it was given.
    let open = request("/").header(COOKIE, &session);
    let open = send(&router, open.body(Body::empty()).unwrap()).await;
    assert_eq!(open.status(), StatusCode::OK);

    // A file that does not parse, names a setting that does not exist, or
    // sets a lifetime for what this gateway does not issue changes nothing.
    for broken in [
        "[\"alice@example.test\"\n",
        "[\"alice@example.test\"]\nssh_ttl_seconds = 60\n",
        "[\"alice@example.test\"]\nsession_ttl_seconds = 0\n",
        "[\"alice@example.test\"]\ntcp_cert_ttl_seconds = 60\n",
    ] {
        write(broken);
        assert!(table.reload().is_err(), "{broken}");
        assert_eq!(sign_in().await.1, 90);
    }

    // A user who leaves the file, or whose file is gone, gets the gateway's.
    write("[\"bob@example.test\"]\nsession_ttl_seconds = 90\n");
    assert!(table.reload().unwrap());
    assert_eq!(sign_in().await.1, 600);
    write("[\"alice@example.test\"]\nsession_ttl_seconds = 90\n");
    assert!(table.reload().unwrap());
    std::fs::remove_file(&ttls).unwrap();
    assert!(table.reload().unwrap());
    assert_eq!(sign_in().await.1, 600);
}
