//! Tank Machines: dstack confidential VMs on Intel TDX or AMD SEV-SNP whose quote is bound to
//! the session it was asked over.
//!
//! This adapter judges the hardware evidence and that the report data is exactly what the
//! Tank client computed from its own side of the session (`raw`), or the `channel/v1` rule.
//! Tank's own session profile (which member, which release, which keys) is checked by the
//! Tank client, not here.

use super::{Bundle, ProviderAdapter, ProviderInfo, canonical, kinds};
use crate::bindings::Binding;
use crate::error::VerifyError;
use crate::model::Request;

pub struct Tank;

const OFFERED: [&str; 4] = ["raw", "channel/v1", "workload/v1", "rule"];

impl ProviderAdapter for Tank {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "tank".into(),
            title: "Tank Machines".into(),
            status: "preview",
            hardware: kinds(&["tdx", "sev-snp"]),
            evidence: "{ tdx: { quote }, event_log?, app_compose? } or { snp: { report, certs | cert_table } }, and workload_digest for the workload/v1 binding".into(),
            bindings: kinds(&OFFERED),
            gaps: vec![
                "Not yet run against a Tank Machine on real hardware.".into(),
                "Only the hardware evidence and the report data are judged here. The Tank client checks the session profile and the release the Machine runs.".into(),
            ],
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        let evidence = canonical(&request.evidence, &self.info().hardware, "tank")?;
        Ok(evidence.bundle(Binding::resolve(request.binding.as_ref(), &OFFERED, "tank")?))
    }
}
