//! Google Cloud Confidential VMs: Intel TDX (C3) and AMD SEV-SNP (N2D), read in the guest
//! through Linux `configfs-tsm`: `outblob` is the quote or report, and for SEV-SNP `auxblob`
//! is the certificate table with VCEK, ASK and ARK.

use super::{Bundle, ProviderAdapter, ProviderInfo, canonical, kinds};
use crate::bindings::Binding;
use crate::error::VerifyError;
use crate::model::Request;

pub struct GcpCvm;

const OFFERED: [&str; 4] = ["raw", "channel/v1", "workload/v1", "rule"];

impl ProviderAdapter for GcpCvm {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "gcp-cvm".into(),
            title: "Google Cloud Confidential VM".into(),
            status: "preview",
            hardware: kinds(&["tdx", "sev-snp"]),
            evidence: "{ tdx: { quote } } with configfs-tsm's outblob, or { snp: { report, cert_table } } with outblob and auxblob, and workload_digest for the workload/v1 binding".into(),
            bindings: kinds(&OFFERED),
            gaps: vec![
                "Checked with a genuine AMD Milan report and a genuine TDX quote of the same formats, not with evidence captured on Google Cloud.".into(),
                "Google's signed firmware reference values (the launch endorsement for MRTD / MEASUREMENT) are not read: pin the measurement with an allow rule.".into(),
                "The vTPM attestation of go-tpm-tools (a TPM quote with the TEE report inside) is not read; pass the TEE report itself.".into(),
                "A stock image extends no RTMR3 events, so nothing below the firmware and kernel measurements says which workload runs.".into(),
            ],
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        let evidence = canonical(&request.evidence, &self.info().hardware, "gcp-cvm")?;
        Ok(evidence.bundle(Binding::resolve(request.binding.as_ref(), &OFFERED, "gcp-cvm")?))
    }
}
