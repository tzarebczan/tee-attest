//! TLS key observation and pinning (SPEC §5.7, §8.4).
//!
//! `observe_spki` connects to a host, completes a normally validated handshake and returns the
//! sha256 of the leaf certificate's SubjectPublicKeyInfo. `pinned_client` builds a reqwest
//! client whose handshakes complete only when the server's SPKI sha256 equals the attested one
//! (in addition to normal WebPKI validation).

use crate::error::Error;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::Arc;
use std::time::Duration;

/// sha256 (lowercase hex) of a DER certificate's SubjectPublicKeyInfo.
pub fn spki_sha256(cert_der: &[u8]) -> Result<String, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).map_err(|e| format!("certificate does not parse: {e}"))?;
    Ok(crate::crypto::sha256_hex(cert.tbs_certificate.subject_pki.raw))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn roots() -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(store)
}

fn webpki_verifier() -> Arc<WebPkiServerVerifier> {
    WebPkiServerVerifier::builder_with_provider(roots(), provider()).build().expect("webpki verifier builds")
}

/// SHA-256 of the SPKI `host` presents on `port`, after a normally validated handshake.
pub async fn observe_spki(host: &str, port: u16) -> Result<String, Error> {
    let unavailable = |m: String| Error::VerifierUnavailable(format!("{host}: {m}"));
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| unavailable(e.to_string()))?
        .with_root_certificates(roots())
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(host.to_string()).map_err(|e| unavailable(e.to_string()))?;
    let run = async {
        let tcp = tokio::net::TcpStream::connect((host, port)).await.map_err(|e| unavailable(e.to_string()))?;
        let tls = connector.connect(name, tcp).await.map_err(|e| unavailable(e.to_string()))?;
        let (_, conn) = tls.get_ref();
        let leaf = conn.peer_certificates().and_then(|c| c.first()).ok_or_else(|| unavailable("no certificate".into()))?;
        spki_sha256(leaf.as_ref()).map_err(unavailable)
    };
    tokio::time::timeout(Duration::from_secs(15), run).await.map_err(|_| unavailable("timed out".into()))?
}

/// A certificate verifier that accepts only a leaf with the given SPKI sha256, on top of WebPKI.
#[derive(Debug)]
pub struct SpkiPinVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pin: String,
}

impl SpkiPinVerifier {
    pub fn new(spki_sha256: &str) -> Self {
        Self { inner: webpki_verifier(), pin: spki_sha256.to_ascii_lowercase() }
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let seen = spki_sha256(end_entity.as_ref()).map_err(rustls::Error::General)?;
        if seen != self.pin {
            return Err(rustls::Error::General(format!(
                "{}: the key is not the one bound in the gateway's attestation",
                crate::http::TLS_PIN_MISMATCH
            )));
        }
        self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A rustls client config that only completes handshakes with the given SPKI sha256.
pub fn pinned_client_config(spki_sha256: &str) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SpkiPinVerifier::new(spki_sha256)))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// A reqwest client pinned to the given SPKI sha256, built from fixed settings: HTTPS only (a
/// plain-HTTP URL is refused before anything is sent), no redirects, no proxies.
pub fn pinned_client(spki_sha256: &str) -> Result<reqwest::Client, Error> {
    reqwest::Client::builder()
        .tls_backend_preconfigured(pinned_client_config(spki_sha256))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| Error::UnsupportedRequest(format!("cannot build a pinned TLS client: {e}")))
}
