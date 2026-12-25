//! browser-tee: a browser in a confidential VM (Intel TDX, AMD SEV-SNP) or a Nitro enclave.
//!
//! The guest binds four things into its evidence with the `workload/v1` rule (UNIVERSAL §8.3):
//! the caller's TLS connection, the caller's nonce, the session's 32-byte public key and the
//! digest of the workload it runs. That is the only rule offered, so a request that pins no
//! workload fails: there is no weaker browser-tee verdict to fall back to.

use super::{Bundle, HARDWARE_KINDS, ProviderAdapter, ProviderInfo, canonical, kinds};
use crate::bindings::Binding;
use crate::error::VerifyError;
use crate::model::Request;

pub struct BrowserTee;

const OFFERED: [&str; 1] = ["workload/v1"];

impl ProviderAdapter for BrowserTee {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "browser-tee".into(),
            title: "browser-tee (confidential browser)".into(),
            status: "preview",
            hardware: kinds(&HARDWARE_KINDS),
            evidence: "{ tdx: { quote } } | { snp: { report, certs | cert_table } } | { nitro: { document } }, with workload_digest: the imageDigest the guest answered with".into(),
            bindings: kinds(&OFFERED),
            gaps: vec![
                "The guest itself writes the workload digest into its report data. It is worth what the pinned boot chain is worth: when the measurements do not cover the root filesystem (dm-verity with its root hash in the measured kernel command line), whoever can change the disk can claim any digest.".into(),
                "On Google Cloud SEV-SNP the launch measurement covers the firmware only, so there the digest is the guest's own statement.".into(),
                "Tested with synthetic evidence in the format browser-tee guests produce, not yet with a recorded browser-tee session.".into(),
            ],
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        let evidence = canonical(&request.evidence, &self.info().hardware, "browser-tee")?;
        Ok(evidence.bundle(Binding::resolve(request.binding.as_ref(), &OFFERED, "browser-tee")?))
    }
}
