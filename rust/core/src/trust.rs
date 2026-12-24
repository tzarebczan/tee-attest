//! The roots every verdict rests on (UNIVERSAL §4).
//!
//! Production roots are compiled in. Other roots (a simulator, a private PKI, the synthetic
//! chains of the test vectors) come only from the host through [`Host::anchors`], never from
//! a request: [`crate::model::Request`] has no field that could carry one, and a verdict
//! reached under them says `trust_anchors: "custom"`.

use serde::Deserialize;

/// AMD root keys (ARK), by SHA-256 of the certificate's SubjectPublicKeyInfo. Read from
/// `https://kdsintf.amd.com/vcek/v1/{product}/cert_chain` on 2026-12-24 and equal to the
/// copies in the `sev` crate 6.3.0. The VLEK chains end in the same roots.
pub const AMD_ARK_SPKI_SHA256: [(&str, &str); 3] = [
    ("Milan", "9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9"),
    ("Genoa", "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831"),
    ("Turin", "4f125410563a2ab9a50356f9243f6fe0b6f73de98603f53f90339c70e9d7ad08"),
];

/// AWS Nitro Enclaves root certificate (`aws.nitro-enclaves`, valid to 2049-10-28), by SHA-256
/// of its DER. Published by AWS; checked on 2026-12-24 against
/// `https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip`
/// (zip sha256 `8cf60e2b2efca96c6a9e71e851d00c1b6991cc09eadbe64a6a1d1b1eb9faff7c`).
pub const AWS_NITRO_ROOT_DER_SHA256: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

/// Roots a host may put in place of the production ones. A field left out keeps production.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomAnchors {
    /// SHA-256 (hex) of each accepted AMD root's SubjectPublicKeyInfo.
    #[serde(default)]
    pub amd_ark_spki_sha256: Option<Vec<String>>,
    /// SHA-256 (hex) of each accepted Nitro root certificate's DER.
    #[serde(default)]
    pub nitro_root_der_sha256: Option<Vec<String>>,
    /// The Intel SGX root CA certificate to use, DER as hex.
    #[serde(default)]
    pub intel_root_ca_der: Option<String>,
}

/// What the host supplies with every call: the time, and optionally other roots and providers.
/// None of it can come from a request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// Unix seconds. The engine has no clock.
    pub now: u64,
    #[serde(default)]
    pub anchors: Option<CustomAnchors>,
    /// Providers registered by the host, next to the built-in ones.
    #[serde(default)]
    pub providers: Vec<crate::providers::ProviderDescriptor>,
}

fn lower(list: &[String]) -> Vec<String> {
    list.iter().map(|s| s.to_ascii_lowercase()).collect()
}

impl Host {
    pub fn at(now: u64) -> Self {
        Self { now, anchors: None, providers: vec![] }
    }

    /// The accepted AMD roots as `(product, spki sha256)`, and whether they are custom.
    pub fn amd_roots(&self) -> (Vec<(String, String)>, bool) {
        match self.anchors.as_ref().and_then(|a| a.amd_ark_spki_sha256.as_ref()) {
            Some(list) => (lower(list).into_iter().map(|h| (String::new(), h)).collect(), true),
            None => (AMD_ARK_SPKI_SHA256.iter().map(|(p, h)| (p.to_string(), h.to_string())).collect(), false),
        }
    }

    /// The accepted Nitro roots (DER sha256), and whether they are custom.
    pub fn nitro_roots(&self) -> (Vec<String>, bool) {
        match self.anchors.as_ref().and_then(|a| a.nitro_root_der_sha256.as_ref()) {
            Some(list) => (lower(list), true),
            None => (vec![AWS_NITRO_ROOT_DER_SHA256.to_string()], false),
        }
    }

    /// A custom Intel root, when the host set one.
    pub fn intel_root(&self) -> Option<&str> {
        self.anchors.as_ref().and_then(|a| a.intel_root_ca_der.as_deref())
    }
}
