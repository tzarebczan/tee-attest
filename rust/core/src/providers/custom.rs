//! Any other provider. `custom` takes canonical evidence and the caller's choice of binding.
//! A host can also register a provider as data ([`ProviderDescriptor`]): its hardware kinds
//! and its one report-data rule are then fixed, and a request cannot change them.

use super::{Bundle, DstackWorkload, HARDWARE_KINDS, ProviderAdapter, ProviderDescriptor, ProviderInfo, canonical, kinds};
use crate::bindings::Binding;
use crate::error::VerifyError;
use crate::model::{BindingSpec, Request};

pub struct Custom;

pub(super) const OFFERED: [&str; 5] = ["raw", "fields", "channel/v1", "workload/v1", "rule"];

impl ProviderAdapter for Custom {
    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "custom".into(),
            title: "Any provider (canonical evidence)".into(),
            status: "supported",
            hardware: kinds(&HARDWARE_KINDS),
            evidence: "{ tdx: { quote } } | { snp: { report, certs | cert_table } } | { nitro: { document } }, optionally event_log and app_compose with tdx, and workload_digest for the workload/v1 binding".into(),
            bindings: kinds(&OFFERED),
            gaps: vec!["Nothing provider-specific is known here: the binding and the measurements to accept are the caller's to state.".into()],
            builtin: true,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        let evidence = canonical(&request.evidence, &self.info().hardware, "custom")?;
        // Nitro's own fields are its default; TDX and SEV-SNP default to the exact report data.
        let default: BindingSpec = BindingSpec::Named(if evidence.hardware.kind == "nitro" { "fields" } else { "raw" }.into());
        let binding = Binding::resolve(Some(request.binding.as_ref().unwrap_or(&default)), &OFFERED, "custom")?;
        Ok(evidence.bundle(binding))
    }
}

/// A provider the host registered as data.
pub struct Described<'a>(pub &'a ProviderDescriptor);

impl ProviderAdapter for Described<'_> {
    fn info(&self) -> ProviderInfo {
        let binding = match &self.0.binding {
            BindingSpec::Named(name) => name.clone(),
            BindingSpec::Rule(_) => "rule".into(),
        };
        ProviderInfo {
            id: self.0.id.clone(),
            title: if self.0.title.is_empty() { self.0.id.clone() } else { self.0.title.clone() },
            status: "supported",
            hardware: self.0.hardware.clone(),
            evidence: Custom.info().evidence,
            bindings: vec![binding],
            gaps: self.0.gaps.clone(),
            builtin: false,
        }
    }

    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError> {
        let id = self.0.id.as_str();
        if request.binding.is_some() {
            return Err(VerifyError::unsupported(format!("{id} has one binding, fixed when it was registered; remove `binding`")));
        }
        let mut evidence = canonical(&request.evidence, &self.0.hardware, id)?;
        let binding = Binding::resolve(Some(&self.0.binding), &OFFERED, id)?;
        if self.0.dstack {
            evidence.dstack.get_or_insert_with(DstackWorkload::default);
        }
        Ok(evidence.bundle(binding))
    }
}
