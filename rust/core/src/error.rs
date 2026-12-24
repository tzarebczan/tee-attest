//! Why a request could not be judged at all (as opposed to a failed check, which is a verdict).
//!
//! The codes are the SPEC §11 strings. A missing collateral is `verifier_unavailable`: never a
//! pass, never a verdict on the enclave; `needs` then says what to fetch.

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    EvidenceMalformed,
    UnsupportedRequest,
    VerifierUnavailable,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::EvidenceMalformed => "evidence_malformed",
            ErrorCode::UnsupportedRequest => "unsupported_request",
            ErrorCode::VerifierUnavailable => "verifier_unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifyError {
    pub code: ErrorCode,
    pub message: String,
    /// For `verifier_unavailable`: the collateral a host must fetch before asking again.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<Value>,
}

impl VerifyError {
    pub fn malformed(message: impl Into<String>) -> Self {
        Self { code: ErrorCode::EvidenceMalformed, message: message.into(), needs: vec![] }
    }
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self { code: ErrorCode::UnsupportedRequest, message: message.into(), needs: vec![] }
    }
    pub fn unavailable(message: impl Into<String>, needs: Vec<Value>) -> Self {
        Self { code: ErrorCode::VerifierUnavailable, message: message.into(), needs }
    }
    /// Infrastructure failures that are safe to retry once the collateral is there.
    pub fn retryable(&self) -> bool {
        self.code == ErrorCode::VerifierUnavailable
    }
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for VerifyError {}
