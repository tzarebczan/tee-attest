//! Two families of failure, handled differently:
//!   - infrastructure (`retryable() == true`): a network or verifier hiccup. Safe to try again.
//!   - rejections: the enclave or a reply failed a check. Never retried; nothing is sent.
//!
//! `code()` is stable across languages (SPEC §11).

/// Every failure this crate reports. `code()` gives the SPEC §11 string.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The provider's evidence could not be fetched. Retryable when the HTTP status (or a network error) says so.
    #[error("{message}")]
    EvidenceUnavailable { message: String, retryable: bool },
    /// The provider answered with something that is not enclave evidence.
    #[error("{0}")]
    EvidenceMalformed(String),
    /// Intel or NVIDIA collateral/verdict could not be had. Never a pass, never a verdict on the enclave.
    #[error("{0}")]
    VerifierUnavailable(String),
    /// At least one required check failed. `failures` has one line per failed non-optional check.
    #[error("TEE attestation rejected for {provider}/{model}: {}", failures.join("; "))]
    AttestationRejected { provider: String, model: String, failures: Vec<String>, report: String },
    /// Rejected only because the measured software is not one the policy accepts.
    #[error("TEE attestation rejected for {provider}/{model}: {}", failures.join("; "))]
    MeasurementsChanged { provider: String, model: String, failures: Vec<String>, report: String },
    #[error("{0}")]
    SignatureUnavailable(String),
    #[error("{0}")]
    SignatureMismatch(String),
    #[error("{0}")]
    E2eeFailed(String),
    #[error("{0}")]
    ReplyUnsealed(String),
    #[error("{0}")]
    TransportStopped(String),
    #[error("{0}")]
    UnsupportedRequest(String),
    /// The inference request itself failed (DNS, connect, TLS, a broken body). The transport's
    /// error is kept as the source. Retryable, except a TLS pin mismatch (`TLS_PIN_MISMATCH`):
    /// the gateway presented a key other than the attested one, and trying again will not help.
    #[error("{message}")]
    Network {
        message: String,
        #[source]
        cause: crate::http::HttpError,
    },
}

impl Error {
    /// The stable SPEC §11 code.
    pub fn code(&self) -> &'static str {
        match self {
            Error::EvidenceUnavailable { .. } => "evidence_unavailable",
            Error::EvidenceMalformed(_) => "evidence_malformed",
            Error::VerifierUnavailable(_) => "verifier_unavailable",
            Error::AttestationRejected { .. } => "attestation_rejected",
            Error::MeasurementsChanged { .. } => "measurements_changed",
            Error::SignatureUnavailable(_) => "signature_unavailable",
            Error::SignatureMismatch(_) => "signature_mismatch",
            Error::E2eeFailed(_) => "e2ee_failed",
            Error::ReplyUnsealed(_) => "reply_unsealed",
            Error::TransportStopped(_) => "transport_stopped",
            Error::UnsupportedRequest(_) => "unsupported_request",
            Error::Network { .. } => "network_error",
        }
    }

    /// Infrastructure failures that are safe to retry.
    pub fn retryable(&self) -> bool {
        match self {
            Error::EvidenceUnavailable { retryable, .. } => *retryable,
            Error::VerifierUnavailable(_) => true,
            Error::Network { cause, .. } => !cause.pin_mismatch,
            _ => false,
        }
    }

    /// For rejections: one line per failed check (`"{role} {address}: {check}: {detail}"`).
    pub fn failures(&self) -> &[String] {
        match self {
            Error::AttestationRejected { failures, .. } | Error::MeasurementsChanged { failures, .. } => failures,
            _ => &[],
        }
    }

    /// For rejections: the human-readable report of every check.
    pub fn report(&self) -> Option<&str> {
        match self {
            Error::AttestationRejected { report, .. } | Error::MeasurementsChanged { report, .. } => Some(report),
            _ => None,
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
