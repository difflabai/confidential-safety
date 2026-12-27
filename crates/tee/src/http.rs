//! Outbound HTTP clients for code running inside the TEE.

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};

/// Start building an HTTP client that trusts only the Mozilla root
/// certificates compiled into this binary.
///
/// reqwest otherwise reads the operating system's certificate store, which can
/// be redirected at runtime (for example with `SSL_CERT_FILE`). That store is
/// outside the attested code, so it must not decide which servers may receive
/// user content.
pub fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().tls_backend_preconfigured(tls_config())
}

fn bundled_roots() -> RootCertStore {
    // These trust anchors keep Mozilla's name constraints, which are lost when
    // the roots are passed to reqwest as plain certificates.
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

fn tls_config() -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs should support the default TLS versions")
        .with_root_certificates(bundled_roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_builds_with_bundled_roots() {
        assert!(!bundled_roots().is_empty());
        client_builder().build().unwrap();
    }

    #[test]
    fn bundled_roots_keep_their_name_constraints() {
        let store = bundled_roots();
        assert_eq!(store.roots, webpki_roots::TLS_SERVER_ROOTS);
        assert!(
            store
                .roots
                .iter()
                .any(|root| root.name_constraints.is_some())
        );
    }
}
