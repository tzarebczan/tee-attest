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
/// and events naming different reply ids.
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

/// Fold an SSE chat-completion stream into the one JSON object a non-streaming caller expects.
pub fn aggregate_sse(sse: &str) -> Result<Value, Error> {
    struct ToolCall {
        id: Option<String>,
        name: String,
        arguments: String,
    }
    struct Choice {
        content: String,
        reasoning: String,
        tool_calls: Vec<(u64, ToolCall)>,
        finish_reason: Value,
    }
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
            let index = part.get("index").and_then(Value::as_u64).unwrap_or(0);
            let pos = match choices.iter().position(|(i, _)| *i == index) {
                Some(p) => p,
                None => {
                    choices.push((
                        index,
                        Choice { content: String::new(), reasoning: String::new(), tool_calls: vec![], finish_reason: Value::Null },
                    ));
                    choices.len() - 1
                }
            };
            let c = &mut choices[pos].1;
            let empty = Value::Object(Map::new());
            let d = part.get("delta").unwrap_or(&empty);
            if let Some(s) = d.get("content").and_then(Value::as_str) {
                c.content.push_str(s);
            }
            if let Some(s) = d.get("reasoning_content").and_then(Value::as_str) {
                c.reasoning.push_str(s);
            }
            for call in d.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
                let i = call.get("index").and_then(Value::as_u64).unwrap_or(0);
                let tpos = match c.tool_calls.iter().position(|(ti, _)| *ti == i) {
                    Some(p) => p,
                    None => {
                        c.tool_calls.push((i, ToolCall { id: None, name: String::new(), arguments: String::new() }));
                        c.tool_calls.len() - 1
                    }
                };
                let t = &mut c.tool_calls[tpos].1;
                if let Some(id) = call.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    t.id = Some(id.to_string());
                }
                if let Some(f) = call.get("function") {
                    t.name.push_str(f.get("name").and_then(Value::as_str).unwrap_or(""));
                    t.arguments.push_str(f.get("arguments").and_then(Value::as_str).unwrap_or(""));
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
            message.insert("content".into(), json!(c.content));
            if !c.reasoning.is_empty() {
                message.insert("reasoning_content".into(), json!(c.reasoning));
            }
            if !c.tool_calls.is_empty() {
                let calls: Vec<Value> = c
                    .tool_calls
                    .into_iter()
                    .map(|(_, t)| {
                        let mut call = Map::new();
                        if let Some(id) = t.id {
                            call.insert("id".into(), json!(id));
                        }
                        call.insert("type".into(), json!("function"));
                        call.insert("function".into(), json!({ "name": t.name, "arguments": t.arguments }));
                        Value::Object(call)
                    })
                    .collect();
                message.insert("tool_calls".into(), Value::Array(calls));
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
