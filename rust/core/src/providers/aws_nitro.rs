//! AWS Nitro Enclaves: the attestation document the Nitro Secure Module returns
//! (`GetAttestationDocument`), a COSE_Sign1. The enclave chooses `nonce`, `public_key` and
//! `user_data` when it asks for the document.

use super::{Bundle, ProviderAdapter, ProviderInfo, claimed_digest, kinds};
use crate::bindings::Binding;
use crate::error::VerifyError;
use crate::hardware::HardwareEvidence;
use crate::model::Request;
use serde::Deserialize;

pub struct AwsNitro;

const OFFERED: [&str; 4] = ["fields", "channel/v1", "workload/v1", "rule"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    document: String,
    #[serde(default)]
    workload_digest: Option<String>,
}

impl ProviderAdapter for AwsNitro {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "aws-nitro".into(),
            title: "AWS Nitro Enclaves".into(),
            status: "supported",
            hardware: kinds(&["nitro"]),
            evidence: "{ document } with the COSE_Sign1 attestation document (base64 needs the \"base64:\" prefix), and workload_digest for the workload/v1 binding".into(),
            bindings: kinds(&OFFERED),
            gaps: vec![
                "PCR values say which enclave image runs only if you built or reviewed that image: pin pcr0, pcr1, pcr2 (and pcr8 for a signed image) with an allow rule.".into(),
                "AWS publishes no revocation list for the enclave certificates; they are short-lived instead (about three hours).".into(),
                "Nitro has no TCB status, so there is no tcb check.".into(),
            ],
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        let evidence: Evidence = serde_json::from_value(request.evidence.clone())
            .map_err(|e| VerifyError::malformed(format!("aws-nitro: evidence must be {{\"document\"}}: {e}")))?;
        Ok(Bundle {
            hardware: HardwareEvidence {
                kind: "nitro".into(),
                body: crate::encoding::binary("document", &evidence.document, 64 * 1024)?,
                ..Default::default()
            },
            binding: Binding::resolve(request.binding.as_ref(), &OFFERED, "aws-nitro")?,
            dstack: None,
            gpu: None,
            workload_digest: claimed_digest(evidence.workload_digest, "aws-nitro")?,
            tpm: None,
        })
    }
}
