//! dstack measured-boot helpers: the runtime event log and the app compose hash (SPEC §5.8, §5.9).
//!
//! Implemented once, in the pure engine, and re-exported here.

pub use tee_attest_core::bindings::dstack::{DstackEvent, compose_hash_of, decode_event_log, event_value, replay_rtmr3};
