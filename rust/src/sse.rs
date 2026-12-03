//! Reading an OpenAI-style SSE reply exactly once, with one parser, and writing every event out
//! again in one plain form, so what a caller is handed is what was checked.

use crate::error::Error;
use serde_json::{Map, Value, json};

#[derive(Debug, Clone, PartialEq)]
pub enum ReplyEvent {
    Done,
    Data(Value),
}

fn malformed(why: &str) -> Error {
    Error::ReplyUnsealed(format!("The reply was refused: {why}"))
}

/// The top-level string `id` of a JSON value, if any.
pub fn top_id(value: &Value) -> Option<String> {
    value.get("id").and_then(Value::as_str).map(str::to_string)
}

/// Split SSE text into event `data` payloads (EventSource rules: `data:` lines joined with `\n`,
/// a blank line dispatches, `:` lines are comments, CR/LF/CRLF all end lines).
fn sse_data(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut data: Option<String> = None;
    let normalised = text.replace("\r\n", "\n").replace('\r', "\n");
    for line in normalised.split('\n') {
        if line.is_empty() {
            if let Some(d) = data.take() {
                out.push(d);
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = match line.find(':') {
            Some(i) => {
                let v = &line[i + 1..];
                (&line[..i], v.strip_prefix(' ').unwrap_or(v))
            }
            None => (line, ""),
        };
        if field == "data" {
            match &mut data {
                Some(d) => {
                    d.push('\n');
                    d.push_str(value);
                }
                None => data = Some(value.to_string()),
            }
        }
    }
    out
}

/// A whole reply read into events. Refuses data that is not JSON, anything after `[DONE]`,
/// and events naming different reply ids (an empty id counts as different from any other).
#[derive(Debug, Clone)]
pub struct Reply {
    pub events: Vec<ReplyEvent>,
    pub id: Option<String>,
}

pub fn read_reply(text: &str) -> Result<Reply, Error> {
    let mut events = Vec::new();
    let mut id: Option<String> = None;
    let mut ended = false;
    let terminated = if text.ends_with("\n\n") { text.to_string() } else { format!("{text}\n\n") };
    for data in sse_data(&terminated) {
        if ended {
            return Err(malformed("it went on after its end."));
        }
        if data == "[DONE]" {
            ended = true;
            events.push(ReplyEvent::Done);
            continue;
        }
        let value: Value = serde_json::from_str(&data).map_err(|_| malformed("a part of it is not JSON."))?;
        if let Some(this) = top_id(&value) {
            if id.as_ref().is_some_and(|known| *known != this) {
                return Err(malformed("its parts name different replies."));
            }
            id = Some(this);
        }
        events.push(ReplyEvent::Data(value));
    }
    Ok(Reply { events, id })
}

/// One event in canonical SSE form.
pub fn canonical(event: &ReplyEvent) -> String {
    match event {
        ReplyEvent::Done => "data: [DONE]\n\n".into(),
        ReplyEvent::Data(v) => format!("data: {v}\n\n"),
    }
}

/// Whether a value asks for a tool anywhere in it. Too deep to look through is taken to ask.
pub fn asks_for_tool(value: &Value) -> bool {
    fn walk(value: &Value, depth: usize) -> bool {
        if depth > 32 {
            return matches!(value, Value::Object(_) | Value::Array(_));
        }
        match value {
            Value::Array(items) => items.iter().any(|v| walk(v, depth + 1)),
            Value::Object(map) => map.iter().any(|(k, v)| {
                let asks = (k == "tool_calls" || k == "function_call") && !v.is_null() && !matches!(v, Value::Array(a) if a.is_empty());
                asks || walk(v, depth + 1)
            }),
            _ => false,
        }
    }
    walk(value, 0)
}

/// A non-negative integer `index` (no fractional part), 0 when absent.
fn index_of(v: &Value) -> Result<u64, Error> {
    match v.get("index") {
        None | Some(Value::Null) => Ok(0),
        Some(n) => match n.as_f64() {
            Some(f) if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= u64::MAX as f64 => Ok(f as u64),
            _ => Err(malformed("an index is not a non-negative integer.")),
        },
    }
}

/// A string field's text: the string, or for `content` the concatenated `text` of its parts.
fn text_of(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => Some(parts.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect()),
        _ => None,
    }
}

/// Fold an SSE chat-completion stream into the one JSON object a non-streaming caller expects
/// (SPEC §10): every event's `choices[].delta` or `choices[].message` contributes; `content`
/// (or the text of its parts), `reasoning_content`, `reasoning` and `refusal` concatenate;
/// `tool_calls` fold by index; `function_call` name and arguments concatenate; `audio` keeps the
/// last id and concatenates data; `nearai_tool_result` is the last seen; `finish_reason` the
/// last non-null.
pub fn aggregate_sse(sse: &str) -> Result<Value, Error> {
    #[derive(Default)]
    struct ToolCall {
        id: String,
        name: String,
        arguments: String,
    }
    #[derive(Default)]
    struct Choice {
        text: [String; 4],
        tool_calls: Vec<(u64, ToolCall)>,
        function_call: Option<(String, String)>,
        audio: Option<(Value, String)>,
        tool_result: Option<Value>,
        finish_reason: Value,
    }
    const TEXT: [&str; 4] = ["content", "reasoning_content", "reasoning", "refusal"];
    let reply = read_reply(sse)?;
    let mut base = Map::new();
    let mut choices: Vec<(u64, Choice)> = Vec::new();
    let mut usage: Option<Value> = None;
    for event in &reply.events {
        let ReplyEvent::Data(Value::Object(value)) = event else { continue };
        for (k, v) in value {
            match k.as_str() {
                "choices" => {}
                "usage" => {
                    if !v.is_null() {
                        usage = Some(v.clone());
                    }
                }
                _ => {
                    base.insert(k.clone(), v.clone());
                }
            }
        }
        for part in value.get("choices").and_then(Value::as_array).into_iter().flatten() {
            let index = index_of(part)?;
            let pos = match choices.iter().position(|(i, _)| *i == index) {
                Some(p) => p,
                None => {
                    choices.push((index, Choice { finish_reason: Value::Null, ..Default::default() }));
                    choices.len() - 1
                }
            };
            let c = &mut choices[pos].1;
            for holder in ["delta", "message"] {
                let Some(d) = part.get(holder).filter(|d| d.is_object()) else { continue };
                for (slot, field) in TEXT.iter().enumerate() {
                    if let Some(t) = text_of(d.get(*field)) {
                        c.text[slot].push_str(&t);
                    }
                }
                for call in d.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                    let i = index_of(call)?;
                    let tpos = match c.tool_calls.iter().position(|(ti, _)| *ti == i) {
                        Some(p) => p,
                        None => {
                            c.tool_calls.push((i, ToolCall::default()));
                            c.tool_calls.len() - 1
                        }
                    };
                    let t = &mut c.tool_calls[tpos].1;
                    t.id.push_str(call.get("id").and_then(Value::as_str).unwrap_or(""));
                    if let Some(f) = call.get("function") {
                        t.name.push_str(f.get("name").and_then(Value::as_str).unwrap_or(""));
                        t.arguments.push_str(f.get("arguments").and_then(Value::as_str).unwrap_or(""));
                    }
                }
                if let Some(f) = d.get("function_call").filter(|f| f.is_object()) {
                    let fc = c.function_call.get_or_insert_with(Default::default);
                    fc.0.push_str(f.get("name").and_then(Value::as_str).unwrap_or(""));
                    fc.1.push_str(f.get("arguments").and_then(Value::as_str).unwrap_or(""));
                }
                if let Some(a) = d.get("audio").filter(|a| a.is_object()) {
                    let audio = c.audio.get_or_insert_with(|| (Value::Null, String::new()));
                    if let Some(id) = a.get("id").filter(|v| !v.is_null()) {
                        audio.0 = id.clone();
                    }
                    audio.1.push_str(a.get("data").and_then(Value::as_str).unwrap_or(""));
                }
                if let Some(r) = d.get("nearai_tool_result").filter(|r| !r.is_null()) {
                    c.tool_result = Some(r.clone());
                }
            }
            if let Some(fr) = part.get("finish_reason").filter(|v| !v.is_null() && v.as_str() != Some("")) {
                c.finish_reason = fr.clone();
            }
        }
    }
    let mut out = base;
    out.insert("object".into(), json!("chat.completion"));
    let list: Vec<Value> = choices
        .into_iter()
        .map(|(index, c)| {
            let mut message = Map::new();
            message.insert("role".into(), json!("assistant"));
            let [content, reasoning_content, reasoning, refusal] = c.text;
            message.insert("content".into(), json!(content));
            for (k, v) in [("reasoning_content", reasoning_content), ("reasoning", reasoning), ("refusal", refusal)] {
                if !v.is_empty() {
                    message.insert(k.into(), json!(v));
                }
            }
            if !c.tool_calls.is_empty() {
                let calls: Vec<Value> = c
                    .tool_calls
                    .into_iter()
                    .map(|(_, t)| {
                        let mut call = Map::new();
                        if !t.id.is_empty() {
                            call.insert("id".into(), json!(t.id));
                        }
                        call.insert("type".into(), json!("function"));
                        call.insert("function".into(), json!({ "name": t.name, "arguments": t.arguments }));
                        Value::Object(call)
                    })
                    .collect();
                message.insert("tool_calls".into(), Value::Array(calls));
            }
            if let Some((name, arguments)) = c.function_call {
                message.insert("function_call".into(), json!({ "name": name, "arguments": arguments }));
            }
            if let Some((id, data)) = c.audio {
                let mut audio = Map::new();
                if !id.is_null() {
                    audio.insert("id".into(), id);
                }
                audio.insert("data".into(), json!(data));
                message.insert("audio".into(), Value::Object(audio));
            }
            if let Some(r) = c.tool_result {
                message.insert("nearai_tool_result".into(), r);
            }
            json!({ "index": index, "message": Value::Object(message), "finish_reason": c.finish_reason })
        })
        .collect();
    out.insert("choices".into(), Value::Array(list));
    if let Some(u) = usage {
        out.insert("usage".into(), u);
    }
    Ok(Value::Object(out))
}
