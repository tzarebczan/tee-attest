//! dstack measured-boot helpers: the runtime event log and the app compose hash (SPEC §5.8, §5.9).
//!
//! The one implementation: the `tee-attest` crate re-exports this module as `tee_attest::dstack`.

use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};

/// One event of a dstack event log, validated: hex fields are lowercase without `0x`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DstackEvent {
    pub imr: u32,
    pub event_type: u32,
    pub digest: String,
    pub event: String,
    pub event_payload: String,
}

/// A JSON number with no fractional part in `0..=max`.
fn integer(value: Option<&Value>, max: f64) -> Option<f64> {
    let n = value?.as_f64()?;
    (n.is_finite() && n.fract() == 0.0 && (0.0..=max).contains(&n)).then_some(n)
}

/// Hex with an optional `0x`, lowercased; None when it is not hex.
fn hex_text(value: Option<&Value>) -> Option<String> {
    let s = value?.as_str()?;
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    (s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

/// Decode an event log given as a JSON array or as JSON text of one (SPEC §5.9): `imr` and
/// `event_type` integers with `0 ≤ imr ≤ 3` and `0 ≤ event_type < 2^32`; `digest` and
/// `event_payload` hex, an optional `0x` ignored. JSON text holding `null` is malformed, and
/// so is a log whose RTMR3 events can be read in two ways (a colon in a name, or two events
/// for one measured value).
pub fn decode_event_log(value: Option<&Value>) -> Result<Vec<DstackEvent>, String> {
    let parsed;
    let list = match value {
        Some(Value::String(text)) => {
            parsed = serde_json::from_str::<Value>(text).map_err(|e| format!("the event log is not JSON: {e}"))?;
            &parsed
        }
        Some(v) => v,
        None => return Err("there is no event log".into()),
    };
    let items = list.as_array().ok_or("the event log is not a list")?;
    let events: Vec<DstackEvent> = items
        .iter()
        .map(|item| {
            let event = item.get("event").and_then(Value::as_str).map(str::to_string);
            match (
                integer(item.get("imr"), 3.0),
                integer(item.get("event_type"), u32::MAX as f64),
                hex_text(item.get("digest")),
                event,
                hex_text(item.get("event_payload")),
            ) {
                (Some(imr), Some(event_type), Some(digest), Some(event), Some(event_payload)) => {
                    Ok(DstackEvent { imr: imr as u32, event_type: event_type as u32, digest, event, event_payload })
                }
                _ => Err("an event in the log is malformed".to_string()),
            }
        })
        .collect::<Result<_, _>>()?;
    unambiguous(&events)?;
    Ok(events)
}

/// The names whose RTMR3 payloads the verifier reads as measured values.
pub const MEASURED_EVENTS: [&str; 3] = ["compose-hash", "os-image-hash", "app-id"];

/// An RTMR3 event is hashed as `type ":" name ":" payload`, so a name with a colon in it has
/// the digest of another name with another payload: such a log could be relabelled without
/// changing RTMR3. It is refused, and so is a second event for a value the verifier reads.
fn unambiguous(events: &[DstackEvent]) -> Result<(), String> {
    let runtime = || events.iter().filter(|e| e.imr == 3);
    if let Some(event) = runtime().find(|e| e.event.contains(':')) {
        return Err(format!("the RTMR3 event name {:?} contains a colon, so the log can be read in two ways", event.event));
    }
    for name in MEASURED_EVENTS {
        if runtime().filter(|e| e.event == name).count() > 1 {
            return Err(format!("the log has more than one RTMR3 event named \"{name}\""));
        }
    }
    Ok(())
}

/// dstack extends RTMR3 with sha384(type_le32 ":" name ":" payload) for each runtime event.
/// Every digest is recomputed; a logged digest that disagrees is an error, never trusted.
/// Returns the replayed RTMR3 as lowercase hex.
pub fn replay_rtmr3(events: &[DstackEvent]) -> Result<String, String> {
    // Also here: a caller may have built the events itself instead of decoding them.
    unambiguous(events)?;
    let mut rtmr = [0u8; 48].to_vec();
    for event in events.iter().filter(|e| e.imr == 3) {
        let payload = hex::decode(&event.event_payload).map_err(|_| format!("RTMR3 event \"{}\" payload is not hex", event.event))?;
        let mut h = Sha384::new();
        h.update(event.event_type.to_le_bytes());
        h.update(b":");
        h.update(event.event.as_bytes());
        h.update(b":");
        h.update(&payload);
        let computed = h.finalize();
        if !event.digest.is_empty() && event.digest != hex::encode(computed) {
            return Err(format!("event log digest mismatch for RTMR3 event \"{}\"", event.event));
        }
        let mut h = Sha384::new();
        h.update(&rtmr);
        h.update(computed);
        rtmr = h.finalize().to_vec();
    }
    Ok(hex::encode(rtmr))
}

/// The payload of a named RTMR3 event, e.g. "compose-hash", "os-image-hash", "app-id".
pub fn event_value<'a>(events: &'a [DstackEvent], name: &str) -> Option<&'a str> {
    events.iter().find(|e| e.imr == 3 && e.event == name).map(|e| e.event_payload.as_str())
}

/// sha256 of the app compose text, lowercase hex.
pub fn compose_hash_of(app_compose: &str) -> String {
    hex::encode(Sha256::digest(app_compose.as_bytes()))
}
