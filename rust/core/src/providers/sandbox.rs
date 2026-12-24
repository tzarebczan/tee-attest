//! Confidential sandboxes: a sandbox or agent runtime inside any supported TEE that serves
//! its evidence over TLS 1.3 and binds it to that connection with the `channel/v1` rule
//! (UNIVERSAL §5.2). The caller checks, before it sends a secret, that the far end of this
//! very connection is the attested software, and not something relaying its evidence.

use super::{Bundle, ProviderAdapter, ProviderInfo, canonical, kinds};
use crate::bindings::Binding;
use crate::error::VerifyError;
use crate::model::Request;

pub struct Sandbox;

const OFFERED: [&str; 2] = ["channel/v1", "rule"];

impl ProviderAdapter for Sandbox {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "sandbox".into(),
            title: "Confidential sandbox (attested TLS)".into(),
            status: "preview",
            hardware: kinds(&["tdx", "sev-snp", "nitro"]),
            evidence: "{ tdx: { quote } } | { snp: { report, certs | cert_table } } | { nitro: { document } }, fetched over the TLS connection that is being bound".into(),
            bindings: kinds(&OFFERED),
            gaps: vec![
                "The caller must compute the TLS exporter on its own connection. A browser page cannot (fetch does not expose it); a server runtime can.".into(),
                "TLS 1.3 only: the exporter of earlier versions does not bind the handshake without extended master secret.".into(),
                "Tested end to end with synthetic hardware evidence over real TLS 1.3 connections, not yet with a sandbox on real hardware.".into(),
            ],
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        let (hardware, dstack) = canonical(&request.evidence, &self.info().hardware, "sandbox")?;
        Ok(Bundle { hardware, binding: Binding::resolve(request.binding.as_ref(), &OFFERED, "sandbox")?, dstack, gpu: None })
    }
}
