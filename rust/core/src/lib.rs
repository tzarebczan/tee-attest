//! # tee-attest-core
//!
//! The universal attestation verification engine of tee-attest (`spec/UNIVERSAL.md`): is this
//! evidence from genuine confidential hardware, is it bound to me, and does it run software I
//! accept?
//!
//! - **Hardware** ([`hardware`]): Intel TDX (DCAP v4 and v5), AMD SEV-SNP (VCEK or VLEK up to
//!   the pinned ARK), AWS Nitro Enclaves (COSE_Sign1 up to the pinned root).
//! - **Bindings** ([`bindings`]): nonce, key, exact report data, the TLS 1.3 exporter channel
//!   binding, the dstack event log and compose hash.
//! - **Providers** ([`providers`]): one adapter file each for NEAR AI, Venice, Phala/dstack,
//!   Google Cloud confidential VMs, AWS Nitro, Tank, confidential sandboxes, and any other.
//!
//! The engine is a pure function of a [`model::Request`] and a [`trust::Host`]. It has no
//! network, clock, randomness or filesystem: the host passes the time and the collateral in.
//! That is why the same code builds to `wasm32-unknown-unknown` with no imports and gives
//! the same verdict in a browser, an edge worker and a server.
//!
//! ```
//! use tee_attest_core::{Host, Request, verify};
//!
//! let request: Request = serde_json::from_str(r#"{
//!     "provider": "aws-nitro",
//!     "evidence": { "document": "base64:hEShATgioFg=" },
//!     "expect": { "nonce": "000102030405060708090a0b0c0d0e0f" },
//!     "policy": { "measurements": "any" }
//! }"#).unwrap();
//! let verdict = verify(&request, &Host::at(1_798_000_000));
//! assert!(!verdict.ok); // those bytes are no attestation document
//! assert_eq!(verdict.result, "evidence_malformed");
//! ```
//!
//! Cryptography is RustCrypto (`p384`, `rsa`, `sha2`, `sha3`, `hkdf`) and Phala's `dcap-qvl`
//! on its RustCrypto backend; nothing here implements a primitive.

#![forbid(unsafe_code)]

pub mod bindings;
pub mod cbor;
pub mod encoding;
pub mod engine;
pub mod error;
pub mod hardware;
pub mod model;
pub mod providers;
pub mod trust;
pub mod workload;
pub mod x509;

pub use engine::{InspectionReport, call_bytes, call_json, inspect, providers as list_providers, verify, verify_with_adapter};
pub use error::{ErrorCode, VerifyError};
pub use model::{Check, CheckName, Expect, MeasurementPolicy, Policy, Request, Verdict};
pub use providers::{Bundle, ProviderAdapter, ProviderDescriptor, ProviderInfo};
pub use trust::{CustomAnchors, Host};
pub use workload::{WorkloadLayer, WorkloadManifest, compute_workload_digest};
