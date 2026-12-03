//! The outside facts verification rests on, as one replaceable trait:
//!   `tdx_quote`    is this Intel TDX quote genuine, and what is the platform's TCB status? (Intel DCAP)
//!   `gpu_evidence` is this NVIDIA GPU evidence genuine and bound to our nonce? (NVIDIA NRAS)
//!   `tls_spki`     which public key does a host actually present?
//! Tests replace these; nothing else touches the network to decide a verdict.

use crate::error::Error;
use async_trait::async_trait;

/// What Intel DCAP verification of a TDX quote yields (SPEC §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteFacts {
    pub tcb_status: String,
    pub advisory_ids: Vec<String>,
    /// TDATTRIBUTES bit 0 (TUD.DEBUG).
    pub debug_enabled: bool,
    /// 64 bytes.
    pub report_data: Vec<u8>,
    /// 48 bytes.
    pub mr_td: Vec<u8>,
    /// 48 bytes.
    pub mr_config_id: Vec<u8>,
    /// 48 bytes.
    pub rt_mr3: Vec<u8>,
}

/// Why a quote could not be turned into facts.
#[derive(Debug, Clone)]
pub enum QuoteError {
    /// Collateral could not be fetched: `verifier_unavailable`, never a verdict on the enclave.
    Unavailable(String),
    /// Intel's checks failed: a failed `quote` check.
    Bad(String),
}

/// NVIDIA's verdict on one GPU evidence payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuVerdict {
    pub pass: bool,
    pub detail: String,
}

/// The outside verifiers. Implement this to stub them in tests or to point at other services.
#[async_trait]
pub trait Verifiers: Send + Sync {
    /// Verify an Intel TDX quote (hex).
    async fn tdx_quote(&self, quote_hex: &str) -> Result<QuoteFacts, QuoteError>;

    /// Verify NVIDIA GPU evidence (the provider's `nvidia_payload` text) against our nonce.
    /// Errors only with `verifier_unavailable`; a bad payload is `pass: false`.
    async fn gpu_evidence(&self, payload: &str, nonce: &str) -> Result<GpuVerdict, Error>;

    /// Whether `tls_spki` can observe a host's TLS key here.
    fn can_observe_tls(&self) -> bool {
        false
    }

    /// SHA-256 (lowercase hex) of the SubjectPublicKeyInfo the host presents on port 443.
    async fn tls_spki(&self, host: &str) -> Result<String, Error> {
        Err(Error::VerifierUnavailable(format!("cannot observe the TLS key of {host} here")))
    }
}

/// Intel's own Provisioning Certification Service. Not a provider's mirror.
pub const INTEL_PCS_URL: &str = "https://api.trustedservices.intel.com";
pub const NRAS_URL: &str = "https://nras.attestation.nvidia.com/v3/attest/gpu";
pub const NRAS_ISSUER: &str = "https://nras.attestation.nvidia.com";
pub const NRAS_JWKS_URL: &str = "https://nras.attestation.nvidia.com/.well-known/jwks.json";

/// The default verifiers: Intel DCAP and NVIDIA NRAS, both checked locally, and TLS observation.
#[cfg(all(feature = "dcap", feature = "nras"))]
pub struct DefaultVerifiers {
    pub dcap: crate::dcap::DcapVerifier,
    pub nras: crate::nras::NrasVerifier,
    /// Observe gateway TLS keys (on by default).
    pub observe_tls: bool,
}

#[cfg(all(feature = "dcap", feature = "nras"))]
impl DefaultVerifiers {
    pub fn new() -> Self {
        Self { dcap: crate::dcap::DcapVerifier::new(), nras: crate::nras::NrasVerifier::new(), observe_tls: true }
    }
}

#[cfg(all(feature = "dcap", feature = "nras"))]
impl Default for DefaultVerifiers {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(feature = "dcap", feature = "nras"))]
#[async_trait]
impl Verifiers for DefaultVerifiers {
    async fn tdx_quote(&self, quote_hex: &str) -> Result<QuoteFacts, QuoteError> {
        self.dcap.verify(quote_hex).await
    }
    async fn gpu_evidence(&self, payload: &str, nonce: &str) -> Result<GpuVerdict, Error> {
        self.nras.verify(payload, nonce).await
    }
    fn can_observe_tls(&self) -> bool {
        self.observe_tls
    }
    async fn tls_spki(&self, host: &str) -> Result<String, Error> {
        crate::tls::observe_spki(host, 443).await
    }
}
