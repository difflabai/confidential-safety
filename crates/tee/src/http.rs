//! Outbound HTTP clients for code running inside the TEE.

/// Start building an HTTP client that trusts only the Mozilla root
/// certificates compiled into this binary.
///
/// reqwest otherwise reads the operating system's certificate store, which can
/// be redirected at runtime (for example with `SSL_CERT_FILE`). That store is
/// outside the attested code, so it must not decide which servers may receive
/// user content.
pub fn client_builder() -> reqwest::ClientBuilder {
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().map(|der| {
        reqwest::Certificate::from_der(der).expect("bundled root certificate should be readable")
    });
    reqwest::Client::builder().tls_certs_only(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_builds_with_bundled_roots() {
        assert!(!webpki_root_certs::TLS_SERVER_ROOT_CERTS.is_empty());
        client_builder().build().unwrap();
    }
}
