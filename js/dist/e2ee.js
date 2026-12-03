// Field encryption codecs for dstack inference enclaves. Both use the same
// envelope (crypto.ts); they differ in which fields are sealed and whether
// each field is bound to its place by associated data.
//
//   dstack-v1   Venice. Message `content` only, no associated data. Tool
//               definitions, calls and results would travel readable, so they
//               are moved into message text first (toolcalls.ts) and the model's
//               action blocks are turned back into tool calls after decryption.
//   nearai-v3   NEAR AI Cloud (x-encryption-version: 3). Every text field,
//               tool definitions and tool calls included, each bound to the
//               client key and its field path by AES-GCM associated data.
//               Ported from @nearai/inference-sdk (MIT).
import { e2eeDecrypt, e2eeEncrypt, looksEncrypted, newE2eeSession } from "./crypto.js";
import { TeeError } from "./errors.js";
import { concat, fromHex, utf8 } from "./hex.js";
import { asksForTool } from "./sse.js";
import { renderToolRequest, ToolCallStreamParser } from "./toolcalls.js";
const unsealed = (what) => new TeeError("reply_unsealed", `The reply carried ${what}, so it was refused.`);
const open = (value, session, aad) => {
    if (value === "")
        return "";
    if (typeof value !== "string" || !looksEncrypted(value))
        throw unsealed("text that was not sealed to this request");
    try {
        return e2eeDecrypt(value, session, aad);
    }
    catch (cause) {
        throw new TeeError("e2ee_failed", "A reply field did not decrypt under this request's key.", { cause });
    }
};
// ---------- request shape (SPEC §8.2, §8.3): anything not listed is refused before sending ----------
const refuse = (path, why = "is not supported on this wire (it would travel readable or unchecked)") => new TeeError("unsupported_request", `${path} ${why}`);
const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const COMMON_TOP = new Set([
    "model", "messages", "stream", "stream_options", "temperature", "top_p", "max_tokens", "max_completion_tokens", "n", "stop", "seed",
    "presence_penalty", "frequency_penalty", "logit_bias", "logprobs", "top_logprobs", "user", "reasoning_effort", "response_format",
]);
function checkCommon(payload, extraTop) {
    for (const key of Object.keys(payload))
        if (!COMMON_TOP.has(key) && !extraTop.has(key))
            throw refuse(key);
    if (!Array.isArray(payload.messages))
        throw refuse("messages", "must be a list");
    const format = payload.response_format;
    if (format !== undefined && !(isObject(format) && (format.type === "text" || format.type === "json_object") && Object.keys(format).length === 1))
        throw refuse("response_format", "may only be {type: \"text\"} or {type: \"json_object\"} (a json_schema would travel readable)");
}
function checkMessages(messages, roles, keys) {
    messages.forEach((m, i) => {
        if (!isObject(m))
            throw refuse(`messages[${i}]`, "is not an object");
        if (typeof m.role !== "string" || !roles.has(m.role))
            throw refuse(`messages[${i}].role ${JSON.stringify(m.role)}`);
        for (const key of Object.keys(m))
            if (!keys.has(key))
                throw refuse(`messages[${i}].${key}`);
    });
}
const V1_TOOL_TOP = new Set(["tools", "tool_choice", "parallel_tool_calls"]);
const V1_ROLES = new Set(["system", "developer", "user", "assistant"]);
const V1_KEYS = new Set(["role", "content", "reasoning_content", "reasoning", "reasoning_details"]);
/** dstack-v1 request shape, including what the tool shim can carry faithfully. */
export function checkDstackV1Request(payload, toolShim) {
    checkCommon(payload, toolShim ? V1_TOOL_TOP : new Set());
    const roles = toolShim ? new Set([...V1_ROLES, "tool"]) : V1_ROLES;
    const keys = toolShim ? new Set([...V1_KEYS, "tool_calls", "tool_call_id"]) : V1_KEYS;
    checkMessages(payload.messages, roles, keys);
    if (!toolShim)
        return;
    const choice = payload.tool_choice;
    if (choice !== undefined && choice !== "auto" && choice !== "none")
        throw refuse("tool_choice", "may only be \"auto\" or \"none\" on this wire (the text shim cannot force a call)");
    if (payload.parallel_tool_calls !== undefined && payload.parallel_tool_calls !== true)
        throw refuse("parallel_tool_calls", "may only be true on this wire");
    if (payload.tools !== undefined && !Array.isArray(payload.tools))
        throw refuse("tools", "must be a list");
    payload.tools?.forEach((t, i) => {
        if (!isObject(t) || t.type !== "function" || !isObject(t.function) || typeof t.function.name !== "string")
            throw refuse(`tools[${i}]`, "is not a function tool");
    });
}
const V3_TOP = new Set(["tools", "tool_choice", "parallel_tool_calls", "function_call"]);
const V3_ROLES = new Set(["system", "developer", "user", "assistant", "tool", "function"]);
const V3_KEYS = new Set(["role", "content", "name", "refusal", "reasoning_content", "reasoning", "reasoning_details", "audio", "tool_calls", "tool_call_id", "function_call"]);
const V3_FUNCTION = new Set(["name", "description", "parameters", "strict"]);
/** nearai-v3 request shape: every content-bearing field is one the codec seals. */
export function checkNearaiV3Request(payload) {
    checkCommon(payload, V3_TOP);
    const messages = payload.messages;
    checkMessages(messages, V3_ROLES, V3_KEYS);
    messages.forEach((m, i) => {
        const msg = m;
        if (msg.audio !== undefined && msg.audio !== null) {
            if (!isObject(msg.audio))
                throw refuse(`messages[${i}].audio`, "is not an object");
            for (const key of Object.keys(msg.audio))
                if (key !== "id" && key !== "data")
                    throw refuse(`messages[${i}].audio.${key}`);
        }
        if (msg.tool_calls !== undefined && msg.tool_calls !== null) {
            if (!Array.isArray(msg.tool_calls))
                throw refuse(`messages[${i}].tool_calls`, "must be a list");
            msg.tool_calls.forEach((c, j) => {
                if (!isObject(c) || !isObject(c.function))
                    throw refuse(`messages[${i}].tool_calls[${j}]`, "is not a function call");
                for (const key of Object.keys(c))
                    if (!["id", "type", "function", "index"].includes(key))
                        throw refuse(`messages[${i}].tool_calls[${j}].${key}`);
                for (const key of Object.keys(c.function))
                    if (key !== "name" && key !== "arguments")
                        throw refuse(`messages[${i}].tool_calls[${j}].function.${key}`);
            });
        }
        if (msg.function_call !== undefined && msg.function_call !== null) {
            if (!isObject(msg.function_call))
                throw refuse(`messages[${i}].function_call`, "is not an object");
            for (const key of Object.keys(msg.function_call))
                if (key !== "name" && key !== "arguments")
                    throw refuse(`messages[${i}].function_call.${key}`);
        }
        if (Array.isArray(msg.content))
            return;
        if (msg.content !== undefined && msg.content !== null && typeof msg.content !== "string")
            throw refuse(`messages[${i}].content`, "is not text or parts");
    });
    if (payload.tools !== undefined) {
        if (!Array.isArray(payload.tools))
            throw refuse("tools", "must be a list");
        payload.tools.forEach((t, i) => {
            if (!isObject(t) || t.type !== "function" || !isObject(t.function))
                throw refuse(`tools[${i}]`, "is not a function tool");
            for (const key of Object.keys(t))
                if (key !== "type" && key !== "function")
                    throw refuse(`tools[${i}].${key}`);
            for (const key of Object.keys(t.function))
                if (!V3_FUNCTION.has(key))
                    throw refuse(`tools[${i}].function.${key}`);
            if (typeof t.function.name !== "string")
                throw refuse(`tools[${i}].function.name`, "must be text");
            if (t.function.description !== undefined && typeof t.function.description !== "string")
                throw refuse(`tools[${i}].function.description`, "must be text");
        });
    }
    const choice = payload.tool_choice;
    if (choice !== undefined && !["auto", "none", "required"].includes(choice)) {
        if (!isObject(choice) || choice.type !== "function" || !isObject(choice.function) || typeof choice.function.name !== "string" || Object.keys(choice.function).length !== 1)
            throw refuse("tool_choice");
    }
    const call = payload.function_call;
    if (call !== undefined && call !== "auto" && call !== "none") {
        if (!isObject(call) || typeof call.name !== "string" || Object.keys(call).length !== 1)
            throw refuse("function_call");
    }
}
// ---------- reply shape: a container of the wrong type is refused, never passed through ----------
function checkReplyHolder(h) {
    const bad = (what) => unsealed(`a malformed ${what}`);
    if (h.content !== undefined && h.content !== null && typeof h.content !== "string") {
        if (!Array.isArray(h.content) || h.content.some((p) => !isObject(p) || typeof p.text !== "string"))
            throw bad("content");
    }
    for (const f of ["audio", "function_call", "nearai_tool_result"])
        if (h[f] !== undefined && h[f] !== null && !isObject(h[f]))
            throw bad(f);
    if (h.tool_calls !== undefined && h.tool_calls !== null) {
        if (!Array.isArray(h.tool_calls) || h.tool_calls.some((c) => !isObject(c) || (c.function !== undefined && !isObject(c.function))))
            throw bad("tool_calls");
    }
}
function checkReplyEvent(value) {
    if (!isObject(value))
        throw unsealed("an event that is not an object");
    if (value.choices === undefined || value.choices === null)
        return [];
    if (!Array.isArray(value.choices))
        throw unsealed("malformed choices");
    for (const c of value.choices) {
        if (!isObject(c))
            throw unsealed("a malformed choice");
        if (c.index !== undefined && !(Number.isInteger(c.index) && c.index >= 0))
            throw unsealed("a choice index that is not a whole number");
        for (const h of [c.delta, c.message]) {
            if (h === undefined || h === null)
                continue;
            if (!isObject(h))
                throw unsealed("a malformed message");
            checkReplyHolder(h);
        }
    }
    return value.choices;
}
// ---------- dstack-v1 (Venice) ----------
const V1_WORDS = ["content", "reasoning_content", "reasoning", "refusal"];
export const dstackV1 = {
    id: "dstack-v1",
    seal(payload, modelPublicKey) {
        checkDstackV1Request(payload, true);
        const body = structuredClone(payload);
        // "none": the model is not offered tools at all.
        if (body.tool_choice === "none")
            delete body.tools;
        renderToolRequest(body);
        for (const message of body.messages ?? []) {
            delete message.reasoning_content;
            delete message.reasoning;
            delete message.reasoning_details;
            if (message.content === null || message.content === undefined)
                continue;
            const text = typeof message.content === "string"
                ? message.content
                : message.content
                    .map((part) => {
                    if (part.type && part.type !== "text")
                        throw new TeeError("unsupported_request", `a ${part.type} message part cannot be sealed on this wire`);
                    return part.text ?? "";
                })
                    .join("\n");
            message.content = e2eeEncrypt(text, modelPublicKey);
        }
        body.stream = true;
        const session = newE2eeSession();
        return { body, session, clientPublicKey: session.publicKeyHex };
    },
    opener(session) {
        const parsers = new Map();
        return (value, final) => {
            if (final) {
                // The stream ended: anything a parser still holds is handed over, not lost.
                const choices = [...parsers.entries()]
                    .filter(([, state]) => !state.done)
                    .map(([index, state]) => {
                    const piece = state.parser.flush();
                    const delta = {};
                    if (piece.content)
                        delta.content = piece.content;
                    if (piece.toolCalls.length > 0)
                        delta.tool_calls = piece.toolCalls.map((call) => ({ index: state.calls++, ...call }));
                    return { index, delta };
                })
                    .filter((c) => Object.keys(c.delta).length > 0);
                return choices.length ? { choices } : null;
            }
            // Only we turn the model's text into tool calls; one the relay wrote is not the model's.
            if (asksForTool(value))
                throw unsealed("a tool call outside the sealed text");
            for (const choice of checkReplyEvent(value)) {
                for (const holder of [choice.delta, choice.message]) {
                    if (!holder)
                        continue;
                    for (const field of V1_WORDS)
                        if (holder[field] != null)
                            holder[field] = open(holder[field], session);
                }
                const holder = choice.delta ?? choice.message;
                if (!holder)
                    continue;
                const index = choice.index ?? 0;
                const state = parsers.get(index) ?? { parser: new ToolCallStreamParser(), calls: 0, done: false };
                parsers.set(index, state);
                const pieces = [state.parser.push(typeof holder.content === "string" ? holder.content : "")];
                if (choice.finish_reason) {
                    pieces.push(state.parser.flush());
                    state.done = true;
                }
                const content = pieces.map((p) => p.content).join("");
                const calls = pieces.flatMap((p) => p.toolCalls);
                if (typeof holder.content === "string" || content)
                    holder.content = content;
                if (calls.length > 0)
                    holder.tool_calls = calls.map((call) => ({ index: state.calls++, ...call }));
                if (choice.finish_reason === "stop" && state.parser.sawToolCall)
                    choice.finish_reason = "tool_calls";
            }
            return value;
        };
    },
};
// ---------- nearai-v3 (NEAR AI Cloud) ----------
const V3_REQUEST_AAD = "nearai-e2ee-request-v3";
const fieldAad = (base, label) => concat(base, new Uint8Array([0]), utf8(label));
export const nearaiV3 = {
    id: "nearai-v3",
    seal(payload, modelPublicKey) {
        checkNearaiV3Request(payload);
        const session = newE2eeSession();
        // The request AAD binds every field to the key the reply will be sealed to.
        const base = concat(utf8(V3_REQUEST_AAD), new Uint8Array([1]), fromHex(session.publicKeyHex));
        const seal = (text, label) => e2eeEncrypt(text, modelPublicKey, fieldAad(base, label));
        const sealField = (o, field, label) => {
            if (typeof o[field] === "string")
                o[field] = seal(o[field], label);
        };
        const sealCall = (fn, path, args) => {
            sealField(fn, "name", `${path}.name`);
            if (args)
                sealField(fn, "arguments", `${path}.arguments`);
        };
        const body = structuredClone(payload);
        for (const m of body.messages ?? []) {
            if (typeof m.content === "string")
                m.content = seal(m.content, "messages[].content");
            else if (Array.isArray(m.content))
                m.content = seal(JSON.stringify(m.content), "messages[].content");
            for (const f of ["reasoning_content", "reasoning", "name", "refusal"])
                sealField(m, f, `messages[].${f}`);
            delete m.reasoning_details;
            if (m.audio && typeof m.audio === "object")
                sealField(m.audio, "data", "messages[].audio.data");
            for (const call of m.tool_calls ?? [])
                if (call.function)
                    sealCall(call.function, "messages[].tool_calls[].function", true);
            if (m.function_call && typeof m.function_call === "object")
                sealCall(m.function_call, "messages[].function_call", true);
        }
        for (const tool of body.tools ?? []) {
            const fn = tool.function;
            if (!fn)
                continue;
            sealField(fn, "name", "tools[].function.name");
            sealField(fn, "description", "tools[].function.description");
            if (fn.parameters !== undefined)
                fn.parameters = seal(JSON.stringify(fn.parameters), "tools[].function.parameters");
        }
        if (body.tool_choice && typeof body.tool_choice === "object" && body.tool_choice.function)
            sealField(body.tool_choice.function, "name", "tool_choice.function.name");
        if (body.function_call && typeof body.function_call === "object")
            sealCall(body.function_call, "function_call", false);
        body.stream = true;
        return { body, session, clientPublicKey: session.publicKeyHex.slice(2) };
    },
    opener(session) {
        const openFields = (o, fields) => {
            for (const f of fields)
                if (o[f] != null)
                    o[f] = open(o[f], session);
        };
        const openMessage = (m) => {
            if (Array.isArray(m.content))
                for (const part of m.content)
                    openFields(part, ["text"]);
            else
                openFields(m, ["content"]);
            openFields(m, ["reasoning_content", "reasoning", "refusal"]);
            if (m.audio && typeof m.audio === "object")
                openFields(m.audio, ["data"]);
            for (const call of m.tool_calls ?? [])
                if (call.function)
                    openFields(call.function, ["name", "arguments"]);
            if (m.function_call && typeof m.function_call === "object")
                openFields(m.function_call, ["name", "arguments"]);
            if (m.nearai_tool_result && typeof m.nearai_tool_result === "object")
                openFields(m.nearai_tool_result, ["output"]);
        };
        return (value, final) => {
            if (final)
                return null;
            for (const choice of checkReplyEvent(value)) {
                if (choice.message)
                    openMessage(choice.message);
                if (choice.delta)
                    openMessage(choice.delta);
            }
            return value;
        };
    },
};
//# sourceMappingURL=e2ee.js.map