//! dstack measured-boot helpers: the runtime event log and the app compose hash (SPEC §5.8, §5.9).

use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};

/// One event of a dstack event log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DstackEvent {
    pub imr: u32,
    pub event_type: u32,
    pub digest: String,
    pub event: String,
    pub event_payload: String,
}

/// Decode an event log given as a JSON array or as JSON text of one.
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
    items
        .iter()
        .map(|item| {
            let num = |k: &str| item.get(k).and_then(Value::as_f64).filter(|n| n.fract() == 0.0);
            let text = |k: &str| item.get(k).and_then(Value::as_str).map(str::to_string);
            match (num("imr"), num("event_type"), text("digest"), text("event"), text("event_payload")) {
                (Some(imr), Some(event_type), Some(digest), Some(event), Some(event_payload)) => Ok(DstackEvent {
                    imr: imr as i64 as u32,
                    // JS `>>> 0`: the type is taken modulo 2^32.
                    event_type: (event_type as i64) as u32,
                    digest,
                    event,
                    event_payload,
                }),
                _ => Err("an event in the log is malformed".to_string()),
            }
        })
        .collect()
}

/// dstack extends RTMR3 with sha384(type_le32 ":" name ":" payload) for each runtime event.
/// Every digest is recomputed; a logged digest that disagrees is an error, never trusted.
/// Returns the replayed RTMR3 as lowercase hex.
pub fn replay_rtmr3(events: &[DstackEvent]) -> Result<String, String> {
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
        if !event.digest.is_empty() && event.digest.to_ascii_lowercase() != hex::encode(computed) {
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
