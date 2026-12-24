//! Venice: `e2ee-*` models served from dstack enclaves on Intel TDX with NVIDIA GPUs. No
//! gateway enclave (SPEC §3).

use super::{Bundle, ProviderAdapter, ProviderInfo, dstack_report, kinds};
use crate::error::VerifyError;
use crate::model::Request;

pub struct Venice;

impl ProviderAdapter for Venice {
    fn info(&self) -> ProviderInfo {
        let mut gaps = dstack_report::gaps();
        gaps.push("Venice's dstack-v1 wire does not bind the reply key (SPEC §13).".into());
        ProviderInfo {
            id: "venice".into(),
            title: "Venice".into(),
            status: "supported",
            hardware: kinds(&["tdx"]),
            evidence: dstack_report::EVIDENCE.replace(" | \"gateway\"", ""),
            bindings: kinds(&["dstack-signer"]),
            gaps,
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        if request.binding.is_some() {
            return Err(VerifyError::unsupported("venice has one binding, the dstack signer rule; remove `binding`"));
        }
        dstack_report::bundle("venice", request, &["model"])
    }
}
