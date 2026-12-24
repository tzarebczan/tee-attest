//! NEAR AI Cloud: dstack enclaves on Intel TDX with NVIDIA GPUs, a gateway enclave in front
//! of the model enclaves (SPEC §3).

use super::{Bundle, ProviderAdapter, ProviderInfo, dstack_report, kinds};
use crate::error::VerifyError;
use crate::model::Request;

pub struct Near;

impl ProviderAdapter for Near {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "near".into(),
            title: "NEAR AI Cloud".into(),
            status: "supported",
            hardware: kinds(&["tdx"]),
            evidence: dstack_report::EVIDENCE.into(),
            bindings: kinds(&["dstack-signer"]),
            gaps: dstack_report::gaps(),
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        if request.binding.is_some() {
            return Err(VerifyError::unsupported("near has one binding, the dstack signer rule; remove `binding`"));
        }
        dstack_report::bundle("near", request, &["model", "gateway"])
    }
}
