use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, SigningKey, generate_simple_self_signed};
use rustls::{
    ClientConfig,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use super::*;
use crate::{
    Capacity,
    forward::{self, FIXED_TCP_GRANT, Gateway},
};

#[tokio::test]
async fn tcp_requires_the_issued_client_key_and_closes_at_expiry() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap().to_string();
    let echo = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut message = [0; 4];
            socket.read_exact(&mut message).await.unwrap();
            socket.write_all(&message).await.unwrap();
            assert_eq!(socket.read(&mut message).await.unwrap(), 0);
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = Arc::new(
        Gateway::new(
            crate::config::TcpConfig {
                upstream: Some(upstream_addr),
                ..Default::default()
            },
            Default::default(),
            32,
        )
        .unwrap(),
    );
    let issuing_proxy = proxy.clone();
    let identity = server_identity();
    let mut roots = RootCertStore::empty();
    roots.add(identity.certs[0].clone()).unwrap();
    let tls = identity.server(Some(&proxy.issuer)).unwrap();
    let handshakes = Capacity::new(32, 100);
    let (generation, allowed) = watch::channel(0);
    let gateway = tokio::spawn(async move {
        while let Ok((socket, peer)) = listener.accept().await {
            tokio::spawn(forward::serve(
                socket,
                peer,
                tls.clone(),
                proxy.clone(),
                handshakes.clone(),
                allowed.clone(),
            ));
        }
    });
    let builder = || ClientConfig::builder().with_root_certificates(roots.clone());
    let connect = |config| async move {
        let socket = TcpStream::connect(addr).await.unwrap();
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), socket)
            .await
    };
    if let Ok(mut unverified) = connect(builder().with_no_client_auth()).await {
        assert!(
            timeout(Duration::from_secs(1), unverified.read(&mut [0; 1]))
                .await
                .unwrap()
                .is_err()
        );
    }

    let client_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let req = named_certificate("Fixture Client")
        .serialize_request(&client_key)
        .unwrap();
    let key = csr_key(&req.pem().unwrap()).unwrap();
    for algorithm in [&PKCS_ECDSA_P256_SHA256, &PKCS_ML_DSA_44] {
        let wrong_key = KeyPair::generate_for(algorithm).unwrap();
        let wrong_csr = named_certificate("Fixture Client")
            .serialize_request(&wrong_key)
            .unwrap();
        assert!(csr_key(&wrong_csr.pem().unwrap()).is_err());
    }
    let mut forged = req.der().to_vec();
    *forged.last_mut().unwrap() ^= 1;
    let forged = format!(
        "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, forged)
    );
    assert!(csr_key(&forged).is_err());
    assert!(csr_key(&wrapped_key_csr(&client_key)).is_err());
    let granted = issuing_proxy
        .issuer
        .issue(&key, 3, 0, FIXED_TCP_GRANT)
        .unwrap();
    let cert = CertificateDer::from_pem_slice(granted.certificate_pem.as_bytes()).unwrap();
    let (_, parsed) = parse_x509_certificate(cert.as_ref()).unwrap();
    assert_eq!(
        parsed.public_key().raw,
        client_key.subject_public_key_info()
    );
    let chain = vec![cert];
    assert!(
        builder()
            .with_client_auth_cert(
                chain.clone(),
                private_key(&KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap())
            )
            .is_err()
    );
    let mut verified = connect(
        builder()
            .with_client_auth_cert(chain.clone(), private_key(&client_key))
            .unwrap(),
    )
    .await
    .unwrap();
    verified.write_all(b"ping").await.unwrap();
    let mut payload = [0; 4];
    timeout(Duration::from_secs(1), verified.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload, b"ping");
    let eof = timeout(Duration::from_secs(5), verified.read(&mut payload))
        .await
        .unwrap();
    assert!(matches!(eof, Ok(0) | Err(_)));
    assert!(unix_seconds().unwrap() >= granted.expires_at);

    let granted = issuing_proxy
        .issuer
        .issue(&key, 30, 0, FIXED_TCP_GRANT)
        .unwrap();
    let cert = CertificateDer::from_pem_slice(granted.certificate_pem.as_bytes()).unwrap();
    let mut verified = connect(
        builder()
            .with_client_auth_cert(vec![cert], private_key(&client_key))
            .unwrap(),
    )
    .await
    .unwrap();
    verified.write_all(b"ping").await.unwrap();
    timeout(Duration::from_secs(1), verified.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    generation.send_replace(1);
    let eof = timeout(Duration::from_secs(1), verified.read(&mut payload))
        .await
        .unwrap();
    assert!(matches!(eof, Ok(0) | Err(_)));
    assert!(unix_seconds().unwrap() < granted.expires_at);
    echo.await.unwrap();
    gateway.abort();
}

fn server_identity() -> Identity {
    let signed = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    Identity {
        certs: vec![signed.cert.der().clone()],
        key: private_key(&signed.signing_key),
    }
}

pub(crate) fn server_fixture() -> (Identity, RootCertStore) {
    let identity = server_identity();
    let mut roots = RootCertStore::empty();
    roots.add(identity.certs[0].clone()).unwrap();
    (identity, roots)
}

fn private_key(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(key.serialize_der()).into()
}

#[tokio::test]
async fn handshakes_prefer_hybrid_post_quantum_key_exchange() {
    use rustls::{NamedGroup, crypto::aws_lc_rs};

    let identity = server_identity();
    let mut roots = RootCertStore::empty();
    roots.add(identity.certs[0].clone()).unwrap();
    let tls = identity.server(None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = tls.accept(socket).await;
        }
    });
    let classical = rustls::crypto::CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    };
    for (provider, expected) in [
        (aws_lc_rs::default_provider(), NamedGroup::X25519MLKEM768),
        (classical, NamedGroup::X25519),
    ] {
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let socket = TcpStream::connect(addr).await.unwrap();
        let stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), socket)
            .await
            .unwrap();
        let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
        assert_eq!(group.name(), expected);
    }
    server.await.unwrap();
}

/// A request whose public key field holds a whole SubjectPublicKeyInfo where
/// the raw key belongs, signed by that key.
fn wrapped_key_csr(key: &KeyPair) -> String {
    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let length = (body.len() as u16).to_be_bytes();
        [&[tag, 0x82][..], &length, body].concat()
    }
    let bits = |body: &[u8]| der(0x03, &[&[0][..], body].concat());
    let ml_dsa_65 = der(
        0x30,
        &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ],
    );
    let wrapped = der(
        0x30,
        &[ml_dsa_65.clone(), bits(&key.subject_public_key_info())].concat(),
    );
    let info = der(
        0x30,
        &[&[0x02, 0x01, 0x00, 0x30, 0x00][..], &wrapped, &[0xa0, 0x00]].concat(),
    );
    let signature = bits(&key.sign(&info).unwrap());
    let request = der(0x30, &[info, ml_dsa_65, signature].concat());
    format!(
        "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, request)
    )
}
