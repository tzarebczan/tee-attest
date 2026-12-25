//! Layer 1: hardware verifiers (UNIVERSAL §4). Each answers one question, offline: is this
//! evidence signed by the vendor's hardware, and what does it report?
//!
//! A new hardware kind is one file implementing [`HardwareVerifier`] and one entry in
//! [`VERIFIERS`]. Nothing above this layer learns how a vendor signs.

pub mod nitro;
pub mod snp;
pub mod tdx;
pub mod tpm2;

use crate::model::SnpTcb;
use crate::trust::Host;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Hardware evidence in canonical form, whatever provider it came from.
#[derive(Debug, Clone, Default)]
pub struct HardwareEvidence {
    /// `tdx`, `sev-snp`, `nitro`.
    pub kind: String,
    /// The quote, report or attestation document.
    pub body: Vec<u8>,
    /// Certificates that came with the evidence, DER, in any order.
    pub certs: Vec<Vec<u8>>,
    /// Vendor collateral that came with the evidence (TDX: the DCAP collateral object).
    pub collateral: Option<Value>,
    /// A product name the caller knows (SEV-SNP reports before version 3 do not say).
    pub product_hint: Option<String>,
}

/// Why evidence did not become facts.
#[derive(Debug, Clone)]
pub enum HardwareError {
    /// The vendor's checks failed: a failed `quote` check.
    Rejected(String),
    /// Collateral is missing: `verifier_unavailable`, with what to fetch.
    Unavailable { message: String, needs: Vec<Value> },
    /// The evidence is not of this kind at all: `evidence_malformed`.
    Malformed(String),
}

/// Kind-specific facts the policy layer reads.
#[derive(Debug, Clone)]
pub enum Details {
    Tdx {
        tcb_status: String,
        advisory_ids: Vec<String>,
        /// The lower of the TCB info's and the QE identity's evaluation numbers: how recent the
        /// Intel documents are that this status was judged with.
        tcb_evaluation_data_number: Option<u32>,
        mr_config_id: Vec<u8>,
        rtmr3: Vec<u8>,
    },
    Snp {
        reported_tcb: SnpTcb,
        policy: u64,
        vmpl: u32,
        guest_svn: u32,
        product: String,
        signer: &'static str,
    },
    Nitro {
        nonce: Option<Vec<u8>>,
        public_key: Option<Vec<u8>>,
        user_data: Option<Vec<u8>>,
        timestamp_ms: u64,
    },
}

/// What genuine hardware reported.
#[derive(Debug, Clone)]
pub struct HardwareFacts {
    /// The value the workload chose (TDX and SEV-SNP: 64 bytes; Nitro: empty, see `Details`).
    pub report_data: Vec<u8>,
    /// The hardware says its memory can be read from outside.
    pub debug: bool,
    pub details: Details,
    /// Measured values a policy rule may name.
    pub measurements: BTreeMap<String, String>,
    /// Everything reported, for the verdict's `facts`.
    pub facts: Map<String, Value>,
    /// The roots used for this kind were replaced by the host.
    pub custom_anchors: bool,
}

pub trait HardwareVerifier: Sync {
    fn kind(&self) -> &'static str;
    /// Verify the vendor's signature chain and read the facts.
    fn verify(&self, evidence: &HardwareEvidence, host: &Host) -> Result<HardwareFacts, HardwareError>;
    /// Read the evidence without verifying it, and say which collateral a verification needs.
    fn inspect(&self, evidence: &HardwareEvidence) -> Result<Inspection, HardwareError>;
}

/// Unverified contents and the collateral still to fetch. Never a basis for trust.
#[derive(Debug, Clone, Default)]
pub struct Inspection {
    pub summary: Map<String, Value>,
    pub needs: Vec<Value>,
}

pub static VERIFIERS: [&dyn HardwareVerifier; 3] = [&tdx::Tdx, &snp::Snp, &nitro::Nitro];

pub fn verifier(kind: &str) -> Option<&'static dyn HardwareVerifier> {
    VERIFIERS.iter().copied().find(|v| v.kind() == kind)
}

pub(crate) fn hex_value(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}
