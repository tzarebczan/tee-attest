//! # tee-attest
//!
//! Verify confidential-inference enclaves yourself (Intel TDX + NVIDIA GPU, dstack), pin what
//! you saw, seal prompts to the attested key, and check the enclave's signature on every reply.
//! NEAR AI Cloud and Venice are built in; other providers implement [`providers::Provider`].
//!
//! The protocol is `spec/SPEC.md` in this repository; check names, error codes, codecs and
//! signature layouts follow it exactly.
//!
//! With the default features (`dcap`, `nras`):
//!
//! ```no_run
//! # #[cfg(all(feature = "dcap", feature = "nras"))]
//! # {
//! use std::sync::Arc;
//! use tee_attest::{Attestor, AttestorOptions, AttestedClient, ClientOptions, providers};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let attestor = Attestor::new(AttestorOptions::default())?;
//! let near: Arc<dyn providers::Provider> = Arc::new(providers::near(std::env::var("NEAR_API_KEY").ok(), None));
//! let client = AttestedClient::new(attestor, near, ClientOptions::default())?;
//! let reply = client
//!     .chat_completions(serde_json::json!({
//!         "model": "Qwen/Qwen3.8-27B",
//!         "messages": [{ "role": "user", "content": "Say hi" }],
//!     }))
//!     .await?;
//! if !reply.is_success() {
//!     return Err(format!("HTTP {}: {}", reply.status, reply.body).into()); // e.g. 402: no credit
//! }
//! let body = reply.json()?;
//! let proof = reply.proof.as_ref().ok_or("no proof")?; // Await mode: present on every 2xx reply
//! println!("{} ({})", body["choices"][0]["message"]["content"], proof.binding);
//! # Ok(()) }
//! # }
//! ```

pub mod attestor;
pub mod client;
pub mod crypto;
#[cfg(feature = "dcap")]
pub mod dcap;
pub mod dstack;
pub mod e2ee;
pub mod enclave;
pub mod error;
pub mod http;
#[cfg(feature = "nras")]
pub mod nras;
pub mod pins;
pub mod providers;
pub mod sse;
pub mod tls;
pub mod verifiers;

/// The universal engine (spec/UNIVERSAL.md): Intel TDX, AMD SEV-SNP and AWS Nitro evidence from
/// any provider, as one pure function of bytes, collateral, policy and the host's time. It has
/// no network and no clock, and is the code the WebAssembly package is built from. Collateral
/// it reports as needed is fetched by the caller, or by the router (router/).
pub use tee_attest_core as universal;

pub use attestor::{Attestation, Attestor, AttestorOptions, Binding, Receipt, ReceiptSink, format_attestation};
pub use client::{
    AttestMode, AttestedClient, ClientOptions, OnUnverified, Reply, ReplyProof, RequiredBinding, SignatureMode, Stats,
    check_reply_signature,
};
pub use e2ee::Codec;
pub use enclave::{Check, CheckName, EnclaveContext, Measurements, Policy, RawReport, Role, VerifiedEnclave, verify_enclave};
pub use error::{Error, Result};
pub use pins::{AllowRule, FilePins, MeasurementPolicy, MemoryPins, Pin, PinStore, PinsSetting};
pub use providers::{Provider, Wire};
#[cfg(all(feature = "dcap", feature = "nras"))]
pub use verifiers::DefaultVerifiers;
pub use verifiers::{GpuVerdict, QuoteError, QuoteFacts, Verifiers};
