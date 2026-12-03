//! Field encryption codecs for dstack inference enclaves (SPEC §8). Both use the same envelope
//! (`crypto.rs`); they differ in which fields are sealed and whether each field is bound to its
//! place by associated data.
//!
//!   dstack-v1   Venice. Message `content` only, no associated data. Tool definitions and calls
//!               would travel readable; the TypeScript reference moves them into message text,
//!               this crate refuses requests that carry them (`unsupported_request`).
//!   nearai-v3   NEAR AI Cloud (x-encryption-version: 3). The fields of SPEC §8.3, tool
//!               definitions and tool calls included, each bound to the client key and its field
//!               path by AAD. Model and sampling fields stay visible.
//!
//! Each codec checks the request against an allowlist (SPEC §8.2, §8.3) before sealing: any
//! other key or shape is refused with `unsupported_request`, naming the field, and nothing is sent.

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

/// Top-level keys both codecs carry (SPEC §8.2).
const COMMON_KEYS: [&str; 19] = [
    "model",
    "messages",
    "stream",
    "stream_options",
    "temperature",
    "top_p",
    "max_tokens",
    "max_completion_tokens",
    "n",
    "stop",
    "seed",
    "presence_penalty",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "top_logprobs",
    "user",
    "reasoning_effort",
    "response_format",
];
const V3_EXTRA_KEYS: [&str; 4] = ["tools", "tool_choice", "parallel_tool_calls", "function_call"];
const V1_ROLES: [&str; 4] = ["system", "developer", "user", "assistant"];
const V1_MESSAGE_KEYS: [&str; 5] = ["role", "content", "reasoning_content", "reasoning", "reasoning_details"];
const V3_ROLES: [&str; 6] = ["system", "developer", "user", "assistant", "tool", "function"];
const V3_MESSAGE_KEYS: [&str; 10] =
    ["role", "content", "name", "refusal", "reasoning_content", "reasoning", "audio", "tool_calls", "tool_call_id", "function_call"];

fn refuse(field: &str, why: &str) -> Error {
    Error::UnsupportedRequest(format!("`{field}` {why}; it would not be sealed, so the request was not sent"))
}

fn only_keys(o: &Map<String, Value>, allowed: &[&str], path: &str) -> Result<(), Error> {
    match o.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(refuse(&format!("{path}{k}"), "is not carried on this wire")),
        None => Ok(()),
    }
}

/// A field that is absent, null, or a string.
fn text_or_null(o: &Map<String, Value>, key: &str, path: &str) -> Result<(), Error> {
    match o.get(key) {
        None | Some(Value::Null) | Some(Value::String(_)) => Ok(()),
        Some(_) => Err(refuse(&format!("{path}{key}"), "is not a string")),
    }
}

fn object<'a>(v: &'a Value, path: &str) -> Result<&'a Map<String, Value>, Error> {
    v.as_object().ok_or_else(|| refuse(path, "is not an object"))
}

/// `response_format` may only ask for text or a JSON object: a schema would travel readable.
fn check_response_format(o: &Map<String, Value>) -> Result<(), Error> {
    match o.get("response_format") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(f)) if f.len() == 1 && matches!(f.get("type").and_then(Value::as_str), Some("text" | "json_object")) => Ok(()),
        Some(_) => Err(refuse("response_format", "may only be {type: \"text\"} or {type: \"json_object\"}")),
    }
}

fn messages(o: &Map<String, Value>) -> Result<&Vec<Value>, Error> {
    o.get("messages").and_then(Value::as_array).ok_or_else(|| refuse("messages", "is not a list"))
}

/// SPEC §8.2 without the tool shim: chat text only.
fn check_v1(payload: &Value) -> Result<(), Error> {
    let o = object(payload, "the request body")?;
    only_keys(o, &COMMON_KEYS, "")?;
    check_response_format(o)?;
    for (i, m) in messages(o)?.iter().enumerate() {
        let path = format!("messages[{i}]");
        let m = object(m, &path)?;
        only_keys(m, &V1_MESSAGE_KEYS, &format!("{path}."))?;
        match m.get("role").and_then(Value::as_str) {
            Some(r) if V1_ROLES.contains(&r) => {}
            _ => return Err(refuse(&format!("{path}.role"), "is not system, developer, user or assistant")),
        }
        match m.get("content") {
            None | Some(Value::Null) | Some(Value::String(_)) => {}
            Some(Value::Array(parts)) => {
                for (j, part) in parts.iter().enumerate() {
                    let ppath = format!("{path}.content[{j}]");
                    let p = object(part, &ppath)?;
                    only_keys(p, &["type", "text"], &format!("{ppath}."))?;
                    if p.get("type").and_then(Value::as_str) != Some("text") || !p.get("text").is_some_and(Value::is_string) {
                        return Err(refuse(&ppath, "is not a text part"));
                    }
                }
            }
            Some(_) => return Err(refuse(&format!("{path}.content"), "is neither text nor parts")),
        }
    }
    Ok(())
}

fn check_call(f: &Value, path: &str, keys: &[&str]) -> Result<(), Error> {
    let f = object(f, path)?;
    only_keys(f, keys, &format!("{path}."))?;
    for k in keys {
        text_or_null(f, k, &format!("{path}."))?;
    }
    Ok(())
}

/// SPEC §8.3.
fn check_v3(payload: &Value) -> Result<(), Error> {
    let o = object(payload, "the request body")?;
    let allowed: Vec<&str> = COMMON_KEYS.iter().chain(V3_EXTRA_KEYS.iter()).copied().collect();
    only_keys(o, &allowed, "")?;
    check_response_format(o)?;
    for (i, m) in messages(o)?.iter().enumerate() {
        let path = format!("messages[{i}]");
        let m = object(m, &path)?;
        only_keys(m, &V3_MESSAGE_KEYS, &format!("{path}."))?;
        match m.get("role").and_then(Value::as_str) {
            Some(r) if V3_ROLES.contains(&r) => {}
            _ => return Err(refuse(&format!("{path}.role"), "is not a supported role")),
        }
        if !matches!(m.get("content"), None | Some(Value::Null) | Some(Value::String(_)) | Some(Value::Array(_))) {
            return Err(refuse(&format!("{path}.content"), "is neither text nor parts"));
        }
        for k in ["name", "refusal", "reasoning_content", "reasoning", "tool_call_id"] {
            text_or_null(m, k, &format!("{path}."))?;
        }
        if let Some(audio) = m.get("audio").filter(|v| !v.is_null()) {
            check_call(audio, &format!("{path}.audio"), &["id", "data"])?;
        }
        match m.get("tool_calls") {
            None | Some(Value::Null) => {}
            Some(Value::Array(calls)) => {
                for (j, call) in calls.iter().enumerate() {
                    let cpath = format!("{path}.tool_calls[{j}]");
                    let c = object(call, &cpath)?;
                    only_keys(c, &["id", "type", "function"], &format!("{cpath}."))?;
                    text_or_null(c, "id", &format!("{cpath}."))?;
                    if !matches!(c.get("type"), None | Some(Value::Null)) && c.get("type").and_then(Value::as_str) != Some("function") {
                        return Err(refuse(&format!("{cpath}.type"), "is not \"function\""));
                    }
                    check_call(c.get("function").unwrap_or(&Value::Null), &format!("{cpath}.function"), &["name", "arguments"])?;
                }
            }
            Some(_) => return Err(refuse(&format!("{path}.tool_calls"), "is not a list")),
        }
        if let Some(f) = m.get("function_call").filter(|v| !v.is_null()) {
            check_call(f, &format!("{path}.function_call"), &["name", "arguments"])?;
        }
    }
    match o.get("tools") {
        None | Some(Value::Null) => {}
        Some(Value::Array(tools)) => {
            for (i, tool) in tools.iter().enumerate() {
                let path = format!("tools[{i}]");
                let t = object(tool, &path)?;
                only_keys(t, &["type", "function"], &format!("{path}."))?;
                if t.get("type").and_then(Value::as_str) != Some("function") {
                    return Err(refuse(&format!("{path}.type"), "is not \"function\""));
                }
                let fpath = format!("{path}.function");
                let f = object(t.get("function").unwrap_or(&Value::Null), &fpath)?;
                only_keys(f, &["name", "description", "parameters", "strict"], &format!("{fpath}."))?;
                if !f.get("name").is_some_and(Value::is_string) {
                    return Err(refuse(&format!("{fpath}.name"), "is not a string"));
                }
                text_or_null(f, "description", &format!("{fpath}."))?;
                if !matches!(f.get("strict"), None | Some(Value::Null) | Some(Value::Bool(_))) {
                    return Err(refuse(&format!("{fpath}.strict"), "is not a boolean"));
                }
            }
        }
        Some(_) => return Err(refuse("tools", "is not a list")),
    }
    match o.get("tool_choice") {
        None | Some(Value::Null) => {}
        Some(Value::String(c)) if matches!(c.as_str(), "auto" | "none" | "required") => {}
        Some(Value::Object(c)) => {
            only_keys(c, &["type", "function"], "tool_choice.")?;
            let named = c.get("type").and_then(Value::as_str) == Some("function")
                && c.get("function")
                    .and_then(Value::as_object)
                    .is_some_and(|f| f.len() == 1 && f.get("name").is_some_and(Value::is_string));
            if !named {
                return Err(refuse("tool_choice", "is not {type: \"function\", function: {name}}"));
            }
        }
        Some(_) => return Err(refuse("tool_choice", "is not auto, none, required or a named function")),
    }
    match o.get("function_call") {
        None | Some(Value::Null) => {}
        Some(Value::String(c)) if matches!(c.as_str(), "auto" | "none") => {}
        Some(Value::Object(f)) if f.len() == 1 && f.get("name").is_some_and(Value::is_string) => {}
        Some(_) => return Err(refuse("function_call", "is not auto, none or {name}")),
    }
    if !matches!(o.get("parallel_tool_calls"), None | Some(Value::Null) | Some(Value::Bool(_))) {
        return Err(refuse("parallel_tool_calls", "is not a boolean"));
    }
    Ok(())
}

impl Codec {
    pub fn id(self) -> &'static str {
        match self {
            Codec::DstackV1 => "dstack-v1",
            Codec::NearaiV3 => "nearai-v3",
        }
    }

    /// Check a chat request against this codec's allowlist (SPEC §8.2, §8.3) without sealing
    /// it: `unsupported_request`, naming the field, for anything that would not be sealed.
    pub fn check(self, payload: &Value) -> Result<(), Error> {
        match self {
            Codec::DstackV1 => check_v1(payload),
            Codec::NearaiV3 => check_v3(payload),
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
    check_v1(payload)?;
    let mut body = payload.clone();
    let obj = body.as_object_mut().ok_or_else(|| unsupported("the request body is not a JSON object"))?;
    if let Some(messages) = obj.get_mut("messages").and_then(Value::as_array_mut) {
        for m in messages {
            let m = m.as_object_mut().ok_or_else(|| unsupported("a message is not an object"))?;
            m.remove("reasoning_content");
            m.remove("reasoning");
            m.remove("reasoning_details");
            let text = match m.get("content") {
                None | Some(Value::Null) => continue,
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(parts)) => {
                    parts.iter().map(|p| p.get("text").and_then(Value::as_str).unwrap_or("")).collect::<Vec<_>>().join("\n")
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
    check_v3(payload)?;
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
            // A present `parameters`, null included, is sealed as its JSON text.
            if let Some(params) = f.get("parameters") {
                let text = serde_json::to_string(params).expect("JSON value serializes");
                f.insert("parameters".into(), seal(&text, "tools[].function.parameters")?);
            }
        }
    }
    if let Some(Value::Object(choice)) = obj.get_mut("tool_choice")
        && let Some(Value::Object(f)) = choice.get_mut("function")
    {
        seal_field(f, "name", "tool_choice.function.name")?;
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

    /// The `choices[].{holder}` objects of one event, shape-checked: `choices` a list of
    /// objects, each holder absent, null or an object.
    fn holders<'a>(value: &'a mut Value, holders: &[&str]) -> Result<Vec<&'a mut Map<String, Value>>, Error> {
        let mut out = Vec::new();
        let Some(event) = value.as_object_mut() else { return Err(unsealed("an event that is not an object")) };
        match event.get_mut("choices") {
            None | Some(Value::Null) => {}
            Some(Value::Array(choices)) => {
                for choice in choices {
                    let Value::Object(choice) = choice else { return Err(unsealed("a choice that is not an object")) };
                    for (key, h) in choice.iter_mut() {
                        if !holders.contains(&key.as_str()) {
                            continue;
                        }
                        match h {
                            Value::Null => {}
                            Value::Object(h) => out.push(h),
                            _ => return Err(unsealed(&format!("a {key} that is not an object"))),
                        }
                    }
                }
            }
            Some(_) => return Err(unsealed("choices that are not a list")),
        }
        Ok(out)
    }

    fn open_v1(&self, value: &mut Value) -> Result<(), Error> {
        // Only the model's sealed text is the model's; a tool call the relay wrote is not.
        if asks_for_tool(value) {
            return Err(unsealed("a tool call outside the sealed text"));
        }
        for h in Self::holders(value, &["delta", "message"])? {
            self.open_fields(h, &V1_WORDS)?;
        }
        Ok(())
    }

    fn open_v3(&self, value: &mut Value) -> Result<(), Error> {
        for m in Self::holders(value, &["message", "delta"])? {
            // Containers are shape-checked before anything in them is opened (SPEC §8.3).
            match m.get_mut("content") {
                None | Some(Value::Null) | Some(Value::String(_)) => self.open_fields(m, &["content"])?,
                Some(Value::Array(parts)) => {
                    for part in parts {
                        match part {
                            Value::Object(p) if p.get("text").is_some_and(Value::is_string) => self.open_fields(p, &["text"])?,
                            _ => return Err(unsealed("a content part without sealed text")),
                        }
                    }
                }
                Some(_) => return Err(unsealed("content that is neither text nor parts")),
            }
            self.open_fields(m, &["reasoning_content", "reasoning", "refusal"])?;
            match m.get_mut("audio") {
                None | Some(Value::Null) => {}
                Some(Value::Object(audio)) => self.open_fields(audio, &["data"])?,
                Some(_) => return Err(unsealed("audio that is not an object")),
            }
            match m.get_mut("tool_calls") {
                None | Some(Value::Null) => {}
                Some(Value::Array(calls)) => {
                    for call in calls {
                        match call.as_object_mut().map(|c| c.get_mut("function")) {
                            Some(Some(Value::Object(f))) => self.open_fields(f, &["name", "arguments"])?,
                            _ => return Err(unsealed("a tool call whose function is not an object")),
                        }
                    }
                }
                Some(_) => return Err(unsealed("tool calls that are not a list")),
            }
            match m.get_mut("function_call") {
                None | Some(Value::Null) => {}
                Some(Value::Object(f)) => self.open_fields(f, &["name", "arguments"])?,
                Some(_) => return Err(unsealed("a function call that is not an object")),
            }
            match m.get_mut("nearai_tool_result") {
                None | Some(Value::Null) => {}
                Some(Value::Object(r)) => self.open_fields(r, &["output"])?,
                Some(_) => return Err(unsealed("a tool result that is not an object")),
            }
        }
        Ok(())
    }
}
