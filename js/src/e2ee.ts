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

export type { E2eeSession } from "./crypto.ts";
import { type E2eeSession, e2eeDecrypt, e2eeEncrypt, looksEncrypted, newE2eeSession } from "./crypto.ts";
import { TeeError } from "./errors.ts";
import { concat, fromHex, utf8 } from "./hex.ts";
import { asksForTool } from "./sse.ts";
import { type OpenAiToolCall, renderToolRequest, ToolCallStreamParser } from "./toolcalls.ts";

type Json = Record<string, unknown>;

export interface SealedRequest {
  readonly body: Json;
  readonly session: E2eeSession;
  /** Headers naming the keys, for the provider adapter to spell. */
  readonly clientPublicKey: string;
}

export interface E2eeCodec {
  readonly id: "dstack-v1" | "nearai-v3";
  seal(payload: Json, modelPublicKey: string): SealedRequest;
  /** A reply opener for one request: takes each SSE event's JSON, returns it opened. Throws on anything unsealed. */
  opener(session: E2eeSession): (value: unknown, final: boolean) => unknown;
}

const unsealed = (what: string) => new TeeError("reply_unsealed", `The reply carried ${what}, so it was refused.`);
const open = (value: unknown, session: E2eeSession, aad?: Uint8Array): string => {
  if (value === "" ) return "";
  if (typeof value !== "string" || !looksEncrypted(value)) throw unsealed("text that was not sealed to this request");
  try {
    return e2eeDecrypt(value, session, aad);
  } catch (cause) {
    throw new TeeError("e2ee_failed", "A reply field did not decrypt under this request's key.", { cause });
  }
};

type Choice = { index?: number; delta?: Json; message?: Json; finish_reason?: string | null };

// ---------- dstack-v1 (Venice) ----------

const V1_WORDS = ["content", "reasoning_content", "reasoning", "refusal"];

export const dstackV1: E2eeCodec = {
  id: "dstack-v1",
  seal(payload, modelPublicKey) {
    const body = structuredClone(payload) as Json & { messages?: Json[] };
    renderToolRequest(body as never);
    for (const message of body.messages ?? []) {
      delete message.reasoning_content;
      delete message.reasoning;
      delete message.reasoning_details;
      if (message.content === null || message.content === undefined) continue;
      const text =
        typeof message.content === "string"
          ? message.content
          : (message.content as Array<{ type?: string; text?: string }>)
              .map((part) => {
                if (part.type && part.type !== "text") throw new TeeError("unsupported_request", `a ${part.type} message part cannot be sealed on this wire`);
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
    const parsers = new Map<number, { parser: ToolCallStreamParser; calls: number }>();
    return (value) => {
      // Only we turn the model's text into tool calls; one the relay wrote is not the model's.
      if (asksForTool(value)) throw unsealed("a tool call outside the sealed text");
      const event = value as { choices?: Choice[] };
      for (const choice of event.choices ?? []) {
        for (const holder of [choice.delta, choice.message]) {
          if (!holder) continue;
          for (const field of V1_WORDS) if (holder[field] != null) holder[field] = open(holder[field], session);
        }
        const holder = choice.delta ?? choice.message;
        if (!holder) continue;
        const index = choice.index ?? 0;
        const state = parsers.get(index) ?? { parser: new ToolCallStreamParser(), calls: 0 };
        parsers.set(index, state);
        const pieces = [state.parser.push(typeof holder.content === "string" ? holder.content : "")];
        if (choice.finish_reason) pieces.push(state.parser.flush());
        const content = pieces.map((p) => p.content).join("");
        const calls: OpenAiToolCall[] = pieces.flatMap((p) => p.toolCalls);
        if (typeof holder.content === "string" || content) holder.content = content;
        if (calls.length > 0) holder.tool_calls = calls.map((call) => ({ index: state.calls++, ...call }));
        if (choice.finish_reason === "stop" && state.parser.sawToolCall) choice.finish_reason = "tool_calls";
      }
      return value;
    };
  },
};

// ---------- nearai-v3 (NEAR AI Cloud) ----------

const V3_REQUEST_AAD = "nearai-e2ee-request-v3";

const fieldAad = (base: Uint8Array, label: string) => concat(base, new Uint8Array([0]), utf8(label));

export const nearaiV3: E2eeCodec = {
  id: "nearai-v3",
  seal(payload, modelPublicKey) {
    const session = newE2eeSession();
    // The request AAD binds every field to the key the reply will be sealed to.
    const base = concat(utf8(V3_REQUEST_AAD), new Uint8Array([1]), fromHex(session.publicKeyHex));
    const seal = (text: string, label: string) => e2eeEncrypt(text, modelPublicKey, fieldAad(base, label));
    const sealField = (o: Json, field: string, label: string) => {
      if (typeof o[field] === "string") o[field] = seal(o[field] as string, label);
    };
    const sealCall = (fn: Json, path: string, args: boolean) => {
      sealField(fn, "name", `${path}.name`);
      if (args) sealField(fn, "arguments", `${path}.arguments`);
    };
    const body = structuredClone(payload) as Json & { messages?: Json[]; tools?: Json[]; tool_choice?: unknown; function_call?: unknown };
    for (const m of body.messages ?? []) {
      if (typeof m.content === "string") m.content = seal(m.content, "messages[].content");
      else if (Array.isArray(m.content)) m.content = seal(JSON.stringify(m.content), "messages[].content");
      for (const f of ["reasoning_content", "reasoning", "name", "refusal"]) sealField(m, f, `messages[].${f}`);
      delete m.reasoning_details;
      if (m.audio && typeof m.audio === "object") sealField(m.audio as Json, "data", "messages[].audio.data");
      for (const call of (m.tool_calls as Json[] | undefined) ?? []) if (call.function) sealCall(call.function as Json, "messages[].tool_calls[].function", true);
      if (m.function_call && typeof m.function_call === "object") sealCall(m.function_call as Json, "messages[].function_call", true);
    }
    for (const tool of body.tools ?? []) {
      const fn = tool.function as Json | undefined;
      if (!fn) continue;
      sealField(fn, "name", "tools[].function.name");
      sealField(fn, "description", "tools[].function.description");
      if (fn.parameters !== undefined) fn.parameters = seal(JSON.stringify(fn.parameters), "tools[].function.parameters");
    }
    if (body.tool_choice && typeof body.tool_choice === "object" && (body.tool_choice as Json).function)
      sealField((body.tool_choice as Json).function as Json, "name", "tool_choice.function.name");
    if (body.function_call && typeof body.function_call === "object") sealCall(body.function_call as Json, "function_call", false);
    body.stream = true;
    return { body, session, clientPublicKey: session.publicKeyHex.slice(2) };
  },
  opener(session) {
    const openFields = (o: Json, fields: string[]) => {
      for (const f of fields) if (o[f] != null) o[f] = open(o[f], session);
    };
    const openMessage = (m: Json) => {
      if (Array.isArray(m.content)) for (const part of m.content as Json[]) openFields(part, ["text"]);
      else openFields(m, ["content"]);
      openFields(m, ["reasoning_content", "reasoning", "refusal"]);
      if (m.audio && typeof m.audio === "object") openFields(m.audio as Json, ["data"]);
      for (const call of (m.tool_calls as Json[] | undefined) ?? []) if (call.function) openFields(call.function as Json, ["name", "arguments"]);
      if (m.function_call && typeof m.function_call === "object") openFields(m.function_call as Json, ["name", "arguments"]);
      if (m.nearai_tool_result && typeof m.nearai_tool_result === "object") openFields(m.nearai_tool_result as Json, ["output"]);
    };
    return (value) => {
      for (const choice of (value as { choices?: Choice[] }).choices ?? []) {
        if (choice.message) openMessage(choice.message);
        if (choice.delta) openMessage(choice.delta);
      }
      return value;
    };
  },
};
