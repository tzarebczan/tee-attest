//! Field encryption codecs for dstack inference enclaves (SPEC §8). Both use the same envelope
//! (`crypto.rs`); they differ in which fields are sealed and whether each field is bound to its
//! place by associated data.
//!
//!   dstack-v1   Venice. Message `content` only, no associated data. Tool definitions and calls
//!               would travel readable; the TypeScript reference moves them into message text,
//!               this crate refuses requests that carry them (`unsupported_request`).
//!   nearai-v3   NEAR AI Cloud (x-encryption-version: 3). Every text field, tool definitions and
//!               tool calls included, each bound to the client key and its field path by AAD.

use crate::crypto::{E2eeSession, e2ee_encrypt, looks_encrypted};
use crate::error::Error;
use crate::sse::asks_for_tool;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Codec {
    /// Venice.
    DstackV1,
    /// NEAR AI Cloud.
    NearaiV3,
}

#[derive(Debug, Clone)]
pub struct SealedRequest {
    pub body: Value,
    pub session: E2eeSession,
    /// The client key as the provider's headers spell it (v1: 04‖x‖y, v3: x‖y).
    pub client_public_key: String,
}

const V3_REQUEST_AAD: &[u8] = b"nearai-e2ee-request-v3";
const V1_WORDS: [&str; 4] = ["content", "reasoning_content", "reasoning", "refusal"];

fn unsealed(what: &str) -> Error {
    Error::ReplyUnsealed(format!("The reply carried {what}, so it was refused."))
}

fn unsupported(what: &str) -> Error {
    Error::UnsupportedRequest(what.to_string())
}

fn seal_err(e: String) -> Error {
    Error::E2eeFailed(format!("sealing failed: {e}"))
}

fn open(value: &Value, session: &E2eeSession, aad: Option<&[u8]>) -> Result<String, Error> {
    match value {
        Value::String(s) if s.is_empty() => Ok(String::new()),
        Value::String(s) if looks_encrypted(s) => {
            session.decrypt(s, aad).map_err(|_| Error::E2eeFailed("A reply field did not decrypt under this request's key.".into()))
        }
        _ => Err(unsealed("text that was not sealed to this request")),
    }
}

fn non_empty(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

impl Codec {
    pub fn id(self) -> &'static str {
        match self {
            Codec::DstackV1 => "dstack-v1",
            Codec::NearaiV3 => "nearai-v3",
        }
    }

    /// Seal a chat request to the model enclave key (`04‖x‖y` or `x‖y` hex). Forces `stream: true`.
    pub fn seal(self, payload: &Value, model_public_key: &str) -> Result<SealedRequest, Error> {
        match self {
            Codec::DstackV1 => seal_v1(payload, model_public_key),
            Codec::NearaiV3 => seal_v3(payload, model_public_key),
        }
    }

    /// A reply opener for one request's session.
    pub fn opener(self, session: E2eeSession) -> Opener {
        Opener { codec: self, session }
    }
}

fn seal_v1(payload: &Value, model_public_key: &str) -> Result<SealedRequest, Error> {
    let mut body = payload.clone();
    let obj = body.as_object_mut().ok_or_else(|| unsupported("the request body is not a JSON object"))?;
    // This codec seals message text only; tools and tool calls would travel readable.
    for key in ["tools", "functions", "tool_choice", "function_call"] {
        // A bare tool_choice string ("auto", "none") names no tool; an object does.
        let carries = if key == "tool_choice" { obj.get(key).is_some_and(Value::is_object) } else { non_empty(obj.get(key)) };
        if carries {
            return Err(unsupported(&format!("`{key}` would travel readable on the dstack-v1 wire; this implementation refuses it")));
        }
    }
    if let Some(messages) = obj.get_mut("messages").and_then(Value::as_array_mut) {
        for m in messages {
            let m = m.as_object_mut().ok_or_else(|| unsupported("a message is not an object"))?;
            if non_empty(m.get("tool_calls")) || non_empty(m.get("function_call")) {
                return Err(unsupported("tool calls would travel readable on the dstack-v1 wire; this implementation refuses them"));
            }
            if matches!(m.get("role").and_then(Value::as_str), Some("tool") | Some("function")) {
                return Err(unsupported("tool results would travel readable on the dstack-v1 wire; this implementation refuses them"));
            }
            m.remove("reasoning_content");
            m.remove("reasoning");
            m.remove("reasoning_details");
            let text = match m.get("content") {
                None | Some(Value::Null) => continue,
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(parts)) => {
                    let mut texts = Vec::new();
                    for part in parts {
                        let kind = part.get("type").and_then(Value::as_str);
                        if kind.is_some_and(|k| k != "text") {
                            return Err(unsupported(&format!("a {} message part cannot be sealed on this wire", kind.unwrap_or(""))));
                        }
                        texts.push(part.get("text").and_then(Value::as_str).unwrap_or("").to_string());
                    }
                    texts.join("\n")
                }
                Some(_) => return Err(unsupported("a message content is neither text nor parts")),
            };
            m.insert("content".into(), Value::String(e2ee_encrypt(&text, model_public_key, None).map_err(seal_err)?));
        }
    }
    obj.insert("stream".into(), Value::Bool(true));
    let session = E2eeSession::new();
    let client_public_key = session.public_key_hex.clone();
    Ok(SealedRequest { body, session, client_public_key })
}

fn seal_v3(payload: &Value, model_public_key: &str) -> Result<SealedRequest, Error> {
    let session = E2eeSession::new();
    // The request AAD binds every field to the key the reply will be sealed to.
    let mut base = V3_REQUEST_AAD.to_vec();
    base.push(1);
    base.extend(hex::decode(&session.public_key_hex).expect("own key is hex"));
    let seal = |text: &str, label: &str| -> Result<Value, Error> {
        let mut aad = base.clone();
        aad.push(0);
        aad.extend_from_slice(label.as_bytes());
        e2ee_encrypt(text, model_public_key, Some(&aad)).map(Value::String).map_err(seal_err)
    };
    let seal_field = |o: &mut Map<String, Value>, field: &str, label: &str| -> Result<(), Error> {
        if let Some(Value::String(s)) = o.get(field) {
            let sealed = seal(s, label)?;
            o.insert(field.into(), sealed);
        }
        Ok(())
    };
    let seal_call = |f: &mut Map<String, Value>, path: &str, args: bool| -> Result<(), Error> {
        seal_field(f, "name", &format!("{path}.name"))?;
        if args {
            seal_field(f, "arguments", &format!("{path}.arguments"))?;
        }
        Ok(())
    };

    let mut body = payload.clone();
    let obj = body.as_object_mut().ok_or_else(|| unsupported("the request body is not a JSON object"))?;
    if let Some(messages) = obj.get_mut("messages").and_then(Value::as_array_mut) {
        for m in messages {
            let Some(m) = m.as_object_mut() else { continue };
            match m.get("content") {
                Some(Value::String(s)) => {
                    let sealed = seal(s, "messages[].content")?;
                    m.insert("content".into(), sealed);
                }
                Some(Value::Array(parts)) => {
                    let text = serde_json::to_string(parts).expect("JSON value serializes");
                    m.insert("content".into(), seal(&text, "messages[].content")?);
                }
                _ => {}
            }
            for f in ["reasoning_content", "reasoning", "name", "refusal"] {
                seal_field(m, f, &format!("messages[].{f}"))?;
            }
            m.remove("reasoning_details");
            if let Some(Value::Object(audio)) = m.get_mut("audio") {
                seal_field(audio, "data", "messages[].audio.data")?;
            }
            if let Some(Value::Array(calls)) = m.get_mut("tool_calls") {
                for call in calls {
                    if let Some(Value::Object(f)) = call.get_mut("function") {
                        seal_call(f, "messages[].tool_calls[].function", true)?;
                    }
                }
            }
            if let Some(Value::Object(f)) = m.get_mut("function_call") {
                seal_call(f, "messages[].function_call", true)?;
            }
        }
    }
    if let Some(Value::Array(tools)) = obj.get_mut("tools") {
        for tool in tools {
            let Some(Value::Object(f)) = tool.get_mut("function") else { continue };
            seal_field(f, "name", "tools[].function.name")?;
            seal_field(f, "description", "tools[].function.description")?;
            if let Some(params) = f.get("parameters") {
                let text = serde_json::to_string(params).expect("JSON value serializes");
                f.insert("parameters".into(), seal(&text, "tools[].function.parameters")?);
            }
        }
    }
    if let Some(Value::Object(choice)) = obj.get_mut("tool_choice") {
        if let Some(Value::Object(f)) = choice.get_mut("function") {
            seal_field(f, "name", "tool_choice.function.name")?;
        }
    }
    if let Some(Value::Object(f)) = obj.get_mut("function_call") {
        seal_call(f, "function_call", false)?;
    }
    obj.insert("stream".into(), Value::Bool(true));
    let client_public_key = session.public_key_hex[2..].to_string();
    Ok(SealedRequest { body, session, client_public_key })
}

/// Opens each SSE event of one reply. Refuses anything unsealed.
pub struct Opener {
    codec: Codec,
    session: E2eeSession,
}

impl Opener {
    /// Open one event in place.
    pub fn open_event(&mut self, value: &mut Value) -> Result<(), Error> {
        match self.codec {
            Codec::DstackV1 => self.open_v1(value),
            Codec::NearaiV3 => self.open_v3(value),
        }
    }

    fn open_fields(&self, o: &mut Map<String, Value>, fields: &[&str]) -> Result<(), Error> {
        for f in fields {
            if let Some(v) = o.get(*f).filter(|v| !v.is_null()) {
                let opened = open(v, &self.session, None)?;
                o.insert((*f).into(), Value::String(opened));
            }
        }
        Ok(())
    }

    fn open_v1(&self, value: &mut Value) -> Result<(), Error> {
        // Only the model's sealed text is the model's; a tool call the relay wrote is not.
        if asks_for_tool(value) {
            return Err(unsealed("a tool call outside the sealed text"));
        }
        for choice in value.get_mut("choices").and_then(Value::as_array_mut).into_iter().flatten() {
            for holder in ["delta", "message"] {
                if let Some(Value::Object(h)) = choice.get_mut(holder) {
                    self.open_fields(h, &V1_WORDS)?;
                }
            }
        }
        Ok(())
    }

    fn open_v3(&self, value: &mut Value) -> Result<(), Error> {
        for choice in value.get_mut("choices").and_then(Value::as_array_mut).into_iter().flatten() {
            for holder in ["message", "delta"] {
                let Some(Value::Object(m)) = choice.get_mut(holder) else { continue };
                if let Some(Value::Array(parts)) = m.get_mut("content") {
                    for part in parts {
                        if let Value::Object(p) = part {
                            self.open_fields(p, &["text"])?;
                        }
                    }
                } else {
                    self.open_fields(m, &["content"])?;
                }
                self.open_fields(m, &["reasoning_content", "reasoning", "refusal"])?;
                if let Some(Value::Object(audio)) = m.get_mut("audio") {
                    self.open_fields(audio, &["data"])?;
                }
                if let Some(Value::Array(calls)) = m.get_mut("tool_calls") {
                    for call in calls {
                        if let Some(Value::Object(f)) = call.get_mut("function") {
                            self.open_fields(f, &["name", "arguments"])?;
                        }
                    }
                }
                if let Some(Value::Object(f)) = m.get_mut("function_call") {
                    self.open_fields(f, &["name", "arguments"])?;
                }
                if let Some(Value::Object(r)) = m.get_mut("nearai_tool_result") {
                    self.open_fields(r, &["output"])?;
                }
            }
        }
        Ok(())
    }
}
