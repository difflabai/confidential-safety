//! On Linux, reqwest's default verifier reads SSL_CERT_FILE.
#![cfg(target_os = "linux")]

use std::{env, time::Duration};

use confidential_safety_tee::http::client_builder;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::{AlertDescription, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::Command,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const TEST_PORT: &str = "CONFIDENTIAL_SAFETY_TEST_TLS_PORT";

async fn check_clients(port: u16) {
    let url = format!("https://127.0.0.1:{port}/");
    let client = |builder: reqwest::ClientBuilder| {
        builder
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    };

    // Prove the test CA is usable through the platform store.
    let response = client(reqwest::Client::builder())
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NO_CONTENT);

    // The same certificate must be rejected by the shared outbound client.
    let error = client(client_builder()).get(url).send().await.unwrap_err();
    assert!(error.is_connect() && !error.is_timeout(), "{error:?}");
}

#[tokio::test]
async fn ssl_cert_file_cannot_extend_tee_trust() {
    if let Ok(port) = env::var(TEST_PORT) {
        return check_clients(port.parse().unwrap()).await;
    }

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "Loopback test CA");
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let roots = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(roots.path(), ca.pem()).unwrap();

    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(socket).await.unwrap();
        assert!(stream.read(&mut [0; 1024]).await.unwrap() > 0);
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();

        let (socket, _) = listener.accept().await.unwrap();
        let error = acceptor.accept(socket).await.unwrap_err();
        assert!(
            matches!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::AlertReceived(AlertDescription::UnknownCA))
            ),
            "unexpected handshake error: {error}"
        );
    });

    // Keep process-wide trust settings unchanged for concurrent tests.
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", "ssl_cert_file_cannot_extend_tee_trust"])
        .env(TEST_PORT, port.to_string())
        .env("SSL_CERT_FILE", roots.path())
        .env_remove("SSL_CERT_DIR")
        .status()
        .await
        .unwrap();
    assert!(status.success());
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}
