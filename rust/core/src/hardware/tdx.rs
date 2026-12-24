//! Intel TDX quotes (DCAP v4 and v5) with Phala's `dcap-qvl`, RustCrypto backend (SPEC §4).
//!
//! The collateral arrives with the request; this code never fetches. Intel signs every piece
//! of it (TCB info, QE identity, CRLs) and `dcap-qvl` checks those signatures against Intel's
//! root, so whoever relayed the collateral is not trusted.

use super::{Details, HardwareError, HardwareEvidence, HardwareFacts, HardwareVerifier, Inspection, hex_value};
use crate::trust::Host;
use dcap_qvl::QuoteCollateralV3;
use dcap_qvl::configs::RustCryptoConfig;
use dcap_qvl::quote::{Quote, Report, TDReport10};
use dcap_qvl::verify::QuoteVerifier;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const INTEL_PCS_URL: &str = "https://api.trustedservices.intel.com";
pub const INTEL_ROOT_CRL_URL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

pub struct Tdx;

fn td_report(report: &Report) -> Result<&TDReport10, String> {
    match report {
        Report::TD10(r) => Ok(r),
        Report::TD15(r) => Ok(&r.base),
        Report::TD15Ex(_) => report.as_td15().map(|r| &r.base).ok_or_else(|| "unsupported TD report layout".to_string()),
        Report::SgxEnclave(_) => Err("an SGX enclave report, not a TDX TD report".into()),
    }
}

/// The collateral's binary fields are hex text (dcap-qvl's Rust JSON). The JavaScript dcap-qvl
/// writes the same fields as arrays of byte values; both are read.
fn hex_byte_fields(mut collateral: Value) -> Value {
    if let Some(object) = collateral.as_object_mut() {
        for name in ["root_ca_crl", "pck_crl", "tcb_info_signature", "qe_identity_signature"] {
            let bytes: Option<Vec<u8>> = object
                .get(name)
                .and_then(Value::as_array)
                .and_then(|items| items.iter().map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok())).collect());
            if let Some(bytes) = bytes {
                object.insert(name.into(), Value::String(hex::encode(bytes)));
            }
        }
    }
    collateral
}

/// How recent Intel's signed documents are. Read only after `dcap-qvl` has checked Intel's
/// signature over both: an older document that Intel signed and that has not expired yet
/// still verifies, so the status it gives is only as current as these say.
struct CollateralAge {
    evaluation: Option<u32>,
    issue_date: Option<String>,
    next_update: Option<String>,
}

fn collateral_age(collateral: &QuoteCollateralV3) -> CollateralAge {
    let member = |text: &str, name: &str| serde_json::from_str::<Value>(text).ok().and_then(|v| v.get(name).cloned());
    let number = |text: &str| member(text, "tcbEvaluationDataNumber").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok());
    let text = |name: &str| member(&collateral.tcb_info, name).and_then(|v| v.as_str().map(str::to_string));
    CollateralAge {
        evaluation: number(&collateral.tcb_info).zip(number(&collateral.qe_identity)).map(|(tcb, qe)| tcb.min(qe)),
        issue_date: text("issueDate"),
        next_update: text("nextUpdate"),
    }
}

/// Which Intel collateral this quote's platform needs (fixed Intel hosts; nothing read from a
/// URL inside the evidence).
fn collateral_need(quote: &Quote) -> Value {
    let fmspc = dcap_qvl::intel::quote_fmspc_with::<RustCryptoConfig>(quote).ok().map(hex::encode);
    let ca = dcap_qvl::intel::quote_ca_with::<RustCryptoConfig>(quote).ok().map(|ca| ca.as_id_str());
    let urls = match (&fmspc, ca) {
        (Some(fmspc), Some(ca)) => json!({
            "pck_crl": format!("{INTEL_PCS_URL}/sgx/certification/v4/pckcrl?ca={ca}&encoding=der"),
            "tcb_info": format!("{INTEL_PCS_URL}/tdx/certification/v4/tcb?fmspc={fmspc}"),
            "qe_identity": format!("{INTEL_PCS_URL}/tdx/certification/v4/qe/identity?update=standard"),
            "root_ca_crl": INTEL_ROOT_CRL_URL,
        }),
        _ => Value::Null,
    };
    json!({ "kind": "intel-pcs-tdx", "fmspc": fmspc, "ca": ca, "urls": urls })
}

impl HardwareVerifier for Tdx {
    fn kind(&self) -> &'static str {
        "tdx"
    }

    fn inspect(&self, evidence: &HardwareEvidence) -> Result<Inspection, HardwareError> {
        let quote = Quote::parse(&evidence.body).map_err(|e| HardwareError::Malformed(format!("the TDX quote does not parse: {e:#}")))?;
        let mut summary = Map::new();
        summary.insert("quote_version".into(), json!(quote.header.version));
        summary.insert("tee_type".into(), json!(quote.header.tee_type));
        if let Ok(td) = td_report(&quote.report) {
            summary.insert("report_data".into(), hex_value(&td.report_data));
            summary.insert("mr_td".into(), hex_value(&td.mr_td));
        }
        let needs = if evidence.collateral.is_none() { vec![collateral_need(&quote)] } else { vec![] };
        Ok(Inspection { summary, needs })
    }

    fn verify(&self, evidence: &HardwareEvidence, host: &Host) -> Result<HardwareFacts, HardwareError> {
        let quote = Quote::parse(&evidence.body).map_err(|e| HardwareError::Malformed(format!("the TDX quote does not parse: {e:#}")))?;
        let Some(collateral) = &evidence.collateral else {
            return Err(HardwareError::Unavailable {
                message: "Intel collateral for this platform did not come with the request".into(),
                needs: vec![collateral_need(&quote)],
            });
        };
        let collateral: QuoteCollateralV3 = serde_json::from_value(hex_byte_fields(collateral.clone()))
            .map_err(|e| HardwareError::Malformed(format!("the collateral is not a DCAP collateral object: {e}")))?;
        let (verifier, custom_anchors) = match host.intel_root() {
            Some(root) => {
                let der = hex::decode(root).map_err(|_| HardwareError::Malformed("the host's Intel root is not hex".into()))?;
                (QuoteVerifier::<RustCryptoConfig>::new_with_config(der), true)
            }
            None => (QuoteVerifier::new_prod().with_config::<RustCryptoConfig>(), false),
        };
        let verified = verifier.verify(&evidence.body, &collateral, host.now).map_err(|e| HardwareError::Rejected(format!("{e:#}")))?;
        let td = td_report(&verified.report).map_err(HardwareError::Rejected)?;

        let mut facts = Map::new();
        facts.insert("quote_version".into(), json!(quote.header.version));
        facts.insert("tcb_status".into(), json!(verified.status));
        facts.insert("advisory_ids".into(), json!(verified.advisory_ids));
        let age = collateral_age(&collateral);
        facts.insert("tcb_evaluation_data_number".into(), json!(age.evaluation));
        facts.insert("tcb_info_issue_date".into(), json!(age.issue_date));
        facts.insert("tcb_info_next_update".into(), json!(age.next_update));
        for (name, value) in [
            ("td_attributes", &td.td_attributes[..]),
            ("xfam", &td.xfam[..]),
            ("mr_seam", &td.mr_seam[..]),
            ("mr_td", &td.mr_td[..]),
            ("mr_config_id", &td.mr_config_id[..]),
            ("mr_owner", &td.mr_owner[..]),
            ("mr_owner_config", &td.mr_owner_config[..]),
            ("rtmr0", &td.rt_mr0[..]),
            ("rtmr1", &td.rt_mr1[..]),
            ("rtmr2", &td.rt_mr2[..]),
            ("rtmr3", &td.rt_mr3[..]),
            ("report_data", &td.report_data[..]),
        ] {
            facts.insert(name.into(), hex_value(value));
        }
        let measurements: BTreeMap<String, String> =
            ["mr_td", "mr_config_id", "mr_owner", "mr_owner_config", "mr_seam", "rtmr0", "rtmr1", "rtmr2", "rtmr3"]
                .iter()
                .map(|name| (name.to_string(), facts[*name].as_str().unwrap_or_default().to_string()))
                .collect();
        Ok(HardwareFacts {
            report_data: td.report_data.to_vec(),
            // TDATTRIBUTES bit 0 is TUD.DEBUG.
            debug: td.td_attributes[0] & 1 == 1,
            details: Details::Tdx {
                tcb_status: verified.status.clone(),
                advisory_ids: verified.advisory_ids.clone(),
                tcb_evaluation_data_number: age.evaluation,
                mr_config_id: td.mr_config_id.to_vec(),
                rtmr3: td.rt_mr3.to_vec(),
            },
            measurements,
            facts,
            custom_anchors,
        })
    }
}
