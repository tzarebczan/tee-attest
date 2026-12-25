//! Phala Cloud and any dstack deployment: a TDX quote from the dstack guest agent with its
//! runtime event log and app compose. dstack leaves the 64 bytes of report data to the app,
//! so the caller states what it expects: the exact bytes (`raw`), or a hash rule.

use super::{Bundle, DstackWorkload, ProviderAdapter, ProviderInfo, claimed_digest, kinds};
use crate::bindings::Binding;
use crate::error::VerifyError;
use crate::hardware::HardwareEvidence;
use crate::model::Request;
use serde_json::Value;

pub struct PhalaDstack;

const OFFERED: [&str; 4] = ["raw", "channel/v1", "workload/v1", "rule"];

impl ProviderAdapter for PhalaDstack {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "phala-dstack".into(),
            title: "Phala Cloud / dstack".into(),
            status: "preview",
            hardware: kinds(&["tdx"]),
            evidence: "{ quote, event_log, app_compose } as the dstack guest agent returns them (GetQuote, Info); event_log and app_compose may instead sit in tcb_info. workload_digest goes with the workload/v1 binding. Other fields are ignored."
                .into(),
            bindings: kinds(&OFFERED),
            gaps: vec![
                "Built from dstack's published formats and checked against recorded NEAR AI dstack evidence; not yet run against Phala Cloud's own endpoints.".into(),
                "Phala's ACI/1 statement and signed per-response receipts are not read.".into(),
                "The KMS and key-provider events are replayed into RTMR3 but not judged; pin os_image_hash and compose_hash with an allow rule.".into(),
            ],
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        let evidence = &request.evidence;
        let malformed = |what: &str| VerifyError::malformed(format!("phala-dstack: {what}"));
        let quote = evidence.get("quote").and_then(Value::as_str).ok_or_else(|| malformed("quote is missing or not a string"))?;
        let quote = crate::encoding::binary("quote", quote, 64 * 1024)?;
        let tcb_info = match evidence.get("tcb_info") {
            Some(Value::String(s)) => serde_json::from_str::<Value>(s).ok(),
            Some(v) if v.is_object() => Some(v.clone()),
            _ => None,
        };
        let from_either = |name: &str| {
            evidence.get(name).filter(|v| !v.is_null()).cloned().or_else(|| tcb_info.as_ref().and_then(|t| t.get(name)).cloned())
        };
        let binding = Binding::resolve(request.binding.as_ref(), &OFFERED, "phala-dstack")?;
        // As the canonical reader has it: null is absent, any other type is malformed.
        let workload_digest = match evidence.get("workload_digest") {
            None | Some(Value::Null) => None,
            Some(Value::String(digest)) => Some(digest.clone()),
            Some(_) => return Err(malformed("workload_digest is not a string")),
        };
        Ok(Bundle {
            hardware: HardwareEvidence { kind: "tdx".into(), body: quote, ..Default::default() },
            binding,
            dstack: Some(DstackWorkload {
                event_log: from_either("event_log"),
                app_compose: from_either("app_compose").and_then(|v| v.as_str().map(str::to_string)),
                claimed_compose_hash: None,
            }),
            gpu: None,
            workload_digest: claimed_digest(workload_digest, "phala-dstack")?,
            tpm: None,
        })
    }
}
