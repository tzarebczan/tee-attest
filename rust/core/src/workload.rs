//! Content-addressed workloads: the `workload/v1` manifest and its digest (UNIVERSAL §8.3).
//!
//! A manifest names a base and an ordered list of immutable layers by their SHA-256. Its
//! digest is one value for the whole composition: change, add, drop or reorder a layer and it
//! is another value. The manifest is the caller's statement of what should run. It proves
//! nothing by itself: the engine compares its digest with the one the evidence is bound to.

use crate::error::VerifyError;
use crate::model::present;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const WORKLOAD_SCHEMA: &str = "workload/v1";
const MAX_LAYERS: usize = 128;
const MAX_NAME: usize = 128;
/// The largest whole number every JSON implementation reads exactly (2^53 - 1).
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadLayer {
    pub name: String,
    /// SHA-256 of the layer's bytes: 64 lowercase hex characters.
    pub sha256: String,
    /// The layer's size. Part of the digest when given.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadManifest {
    /// `workload/v1`.
    pub schema: String,
    #[serde(rename = "baseDigest")]
    pub base_digest: String,
    /// Lowest first. The order is part of the digest.
    pub layers: Vec<WorkloadLayer>,
    #[serde(rename = "profileDigest", default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub profile_digest: Option<String>,
}

/// A SHA-256 as a workload writes it: 64 lowercase hex characters, with no prefix.
pub fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Printable ASCII that JSON writes without an escape, so every port hashes the same bytes.
fn is_layer_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/@:+-".contains(&b))
}

impl WorkloadManifest {
    pub fn validate(&self) -> Result<(), VerifyError> {
        let refuse = |why: String| Err(VerifyError::unsupported(format!("the workload manifest {why}")));
        if self.schema != WORKLOAD_SCHEMA {
            return refuse(format!("has another schema than {WORKLOAD_SCHEMA:?}"));
        }
        if !is_digest(&self.base_digest) {
            return refuse("has a baseDigest that is not 64 lowercase hex characters".into());
        }
        if self.profile_digest.as_deref().is_some_and(|digest| !is_digest(digest)) {
            return refuse("has a profileDigest that is not 64 lowercase hex characters".into());
        }
        if self.layers.is_empty() || self.layers.len() > MAX_LAYERS {
            return refuse(format!("must have 1 to {MAX_LAYERS} layers"));
        }
        let mut seen = HashSet::with_capacity(self.layers.len());
        for (i, layer) in self.layers.iter().enumerate() {
            if !is_layer_name(&layer.name) {
                return refuse(format!("names layer {i} with something else than 1 to {MAX_NAME} of A-Z a-z 0-9 . _ / @ : + -"));
            }
            if !seen.insert(layer.name.as_str()) {
                return refuse(format!("names layer {i} like an earlier one"));
            }
            if !is_digest(&layer.sha256) {
                return refuse(format!("has a sha256 for layer {i} that is not 64 lowercase hex characters"));
            }
            if layer.bytes.is_some_and(|bytes| bytes > MAX_SAFE_INTEGER) {
                return refuse(format!("has a size for layer {i} above 2^53 - 1"));
            }
        }
        Ok(())
    }

    /// The RFC 8785 (JCS) form of the manifest: sorted keys, no whitespace. No value a valid
    /// manifest can hold needs a JSON escape.
    fn canonical(&self) -> String {
        let layers: Vec<String> = self
            .layers
            .iter()
            .map(|layer| {
                let bytes = layer.bytes.map(|n| format!("\"bytes\":{n},")).unwrap_or_default();
                format!("{{{bytes}\"name\":\"{}\",\"sha256\":\"{}\"}}", layer.name, layer.sha256)
            })
            .collect();
        let profile = self.profile_digest.as_ref().map(|digest| format!("\"profileDigest\":\"{digest}\",")).unwrap_or_default();
        format!("{{\"baseDigest\":\"{}\",\"layers\":[{}],{profile}\"schema\":\"{}\"}}", self.base_digest, layers.join(","), self.schema)
    }
}

/// The digest of a manifest: SHA-256 over its canonical form, as 64 lowercase hex characters.
/// A manifest that is not well formed has none.
pub fn compute_workload_digest(manifest: &WorkloadManifest) -> Result<String, VerifyError> {
    manifest.validate()?;
    Ok(hex::encode(Sha256::digest(manifest.canonical())))
}

/// What a request says about its workload, for a binding that commits to a workload digest.
#[derive(Debug, Clone, Default)]
pub struct WorkloadClaim {
    /// The digest the caller pins: `expect.workload_digest`, else the manifest's.
    pub pinned: Option<String>,
    /// The digest of `policy.workload_manifest`.
    pub manifest: Option<String>,
    /// The digest the guest says it runs (`evidence.workload_digest`).
    pub observed: Option<String>,
}

pub const DIGEST_MISSING: &str = "workload_digest_missing";
pub const DIGEST_MISMATCH: &str = "workload_digest_mismatch";

impl WorkloadClaim {
    /// Judge the claim. `bound`: the evidence commits to the observed digest. The error is the
    /// verdict's result when this is the only failed check, and a detail.
    pub fn judge(&self, bound: bool) -> Result<String, (&'static str, String)> {
        let Some(pinned) = &self.pinned else {
            return Err((
                DIGEST_MISSING,
                "neither expect.workload_digest nor policy.workload_manifest was given: no workload is pinned".into(),
            ));
        };
        if self.manifest.as_ref().is_some_and(|digest| digest != pinned) {
            return Err((DIGEST_MISMATCH, "the workload manifest does not have the digest expect.workload_digest pins".into()));
        }
        let Some(observed) = &self.observed else {
            return Err((
                DIGEST_MISSING,
                "the evidence does not say which workload digest it is bound to (evidence.workload_digest)".into(),
            ));
        };
        if observed != pinned {
            return Err((DIGEST_MISMATCH, "the evidence is for another workload digest than the pinned one".into()));
        }
        if !bound {
            return Err(("attestation_rejected", "the evidence is not bound to the workload digest it names".into()));
        }
        Ok(pinned.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> WorkloadManifest {
        serde_json::from_value(serde_json::json!({
            "schema": "workload/v1", "baseDigest": "aa".repeat(32), "profileDigest": "dd".repeat(32),
            "layers": [{ "name": "runtime", "sha256": "bb".repeat(32), "bytes": 7 }, { "name": "app", "sha256": "cc".repeat(32) }],
        }))
        .unwrap()
    }

    #[test]
    fn the_canonical_form_is_sorted_json_without_whitespace() {
        let (a, b, c, d) = ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32), "dd".repeat(32));
        let expected = format!(
            r#"{{"baseDigest":"{a}","layers":[{{"bytes":7,"name":"runtime","sha256":"{b}"}},{{"name":"app","sha256":"{c}"}}],"profileDigest":"{d}","schema":"workload/v1"}}"#
        );
        assert_eq!(manifest().canonical(), expected);
    }

    #[test]
    fn every_part_of_a_manifest_changes_its_digest() {
        let digest = compute_workload_digest(&manifest()).unwrap();
        let edits: [fn(&mut WorkloadManifest); 6] = [
            |m| m.base_digest = "ab".repeat(32),
            |m| m.layers.swap(0, 1),
            |m| m.layers[0].bytes = None,
            |m| m.layers[0].name = "other".into(),
            |m| m.layers.truncate(1),
            |m| m.profile_digest = None,
        ];
        for edit in edits {
            let mut other = manifest();
            edit(&mut other);
            assert_ne!(compute_workload_digest(&other).unwrap(), digest);
        }
    }
}
