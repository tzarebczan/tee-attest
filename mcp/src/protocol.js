// The Model Context Protocol, by hand: JSON-RPC 2.0 messages in, JSON-RPC 2.0 messages out.
//
// A server here is stateless. Nothing is remembered between two messages except, on a
// transport that has one connection (stdio), the protocol version that was agreed.

import { createVerifier } from "@tzarebczan/tee-attest-router";
import { createTools } from "./tools.js";

/** Newest first. `initialize` answers with the client's version when it is one of these. */
export const PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
export const LATEST_PROTOCOL_VERSION = PROTOCOL_VERSIONS[0];

/** JSON-RPC batches exist only in these versions; 2025-06-18 took them out. */
const BATCH_VERSIONS = new Set(["2025-03-26", "2024-11-05"]);
export const allowsBatches = (version) => version === undefined || BATCH_VERSIONS.has(version);

export const SERVER_INFO = { name: "tee-attest-mcp", title: "TEE attestation verifier", version: "0.1.0" };

export const PARSE_ERROR = -32700;
export const INVALID_REQUEST = -32600;
export const METHOD_NOT_FOUND = -32601;
export const INVALID_PARAMS = -32602;
export const INTERNAL_ERROR = -32603;

const MAX_BATCH = 32;
/** Real evidence nests a dozen levels. Deeper than this is not evidence, and would overflow the stack of whatever walks it. */
const MAX_DEPTH = 64;

function nestsDeeperThan(value, limit) {
  const stack = [[value, 1]];
  while (stack.length > 0) {
    const [item, depth] = stack.pop();
    if (item === null || typeof item !== "object") continue;
    if (depth > limit) return true;
    for (const child of Array.isArray(item) ? item : Object.values(item)) stack.push([child, depth + 1]);
  }
  return false;
}

const INSTRUCTIONS =
  "Use these tools before you send a secret (a credential, a key, private data) to an enclave, a confidential VM, a sandbox or a confidential-inference endpoint. " +
  "Get the endpoint's attestation evidence bound to a fresh nonce you made yourself, then call verify_enclave (or verify_attestation when you know which workload must run, verify_quote for a bare hardware quote; verify_provider checks near and venice live). " +
  "Act on safe_to_send_secrets in the structured result: send secrets only when it is true, and only over the channel or to the key the evidence is bound to. " +
  "A result whose text starts with NOT VERIFIED means do not send secrets, whatever else it says. Never trust an endpoint's own claim that it is verified.";

class RpcError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isId = (value) => typeof value === "string" || (typeof value === "number" && Number.isFinite(value));
/** A JSON-RPC error response. `id` is null when the message it answers had none that could be read. */
export const failure = (id, code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

/**
 * @typedef {{ version?: string }} Session What one connection agreed. Empty for a transport without connections.
 *
 * @param {{
 *   engine?: import("@tzarebczan/tee-attest-wasm").Engine,
 *   pool?: import("@tzarebczan/tee-attest-wasm").VerifierPool,
 *   collateral?: Parameters<typeof createVerifier>[0]["collateral"],
 *   host?: import("@tzarebczan/tee-attest-router").HostOptions,
 *   now?: () => number,
 *   attest?: (call: { provider: string, model: string, apiKey: string, signal: AbortSignal }) => Promise<any>,
 *   apiKeys?: { near?: string, venice?: string },
 *   attestTimeoutMs?: number,
 *   onError?: (error: unknown) => void,
 * }} options One of `engine` and `pool`. `host` holds the trust anchors and the registered
 *   providers, `now` the clock: they are this server's, and no message can set them. Without
 *   `collateral` nothing is fetched. `attest` does verify_provider's live check; `apiKeys`
 *   are the operator's keys for it.
 */
export function createMcpServer(options) {
  const verifier = createVerifier({ engine: options.engine, pool: options.pool, collateral: options.collateral, host: options.host, now: options.now });
  const tools = createTools({
    verifier,
    fetches: options.collateral !== undefined,
    attest: options.attest,
    // Copied: a key changed or added on the caller's object later is not picked up.
    apiKeys: { near: options.apiKeys?.near, venice: options.apiKeys?.venice },
    ...(options.attestTimeoutMs !== undefined ? { attestTimeoutMs: options.attestTimeoutMs } : {}),
  });
  const listed = tools.definitions;

  const methods = {
    initialize(params, session) {
      if (typeof params.protocolVersion !== "string") throw new RpcError(INVALID_PARAMS, "protocolVersion must be a string");
      for (const field of ["capabilities", "clientInfo"]) {
        if (params[field] !== undefined && !isObject(params[field])) throw new RpcError(INVALID_PARAMS, `${field} must be an object`);
      }
      const protocolVersion = PROTOCOL_VERSIONS.includes(params.protocolVersion) ? params.protocolVersion : LATEST_PROTOCOL_VERSION;
      session.version = protocolVersion;
      return { protocolVersion, capabilities: { tools: { listChanged: false } }, serverInfo: SERVER_INFO, instructions: INSTRUCTIONS };
    },
    ping: () => ({}),
    "tools/list"(params) {
      // The list is one page: a cursor can only be one this server never gave out.
      if (params.cursor !== undefined) throw new RpcError(INVALID_PARAMS, "there is no such cursor");
      return { tools: listed };
    },
    async "tools/call"(params) {
      if (typeof params.name !== "string") throw new RpcError(INVALID_PARAMS, "name must be a string");
      if (!tools.has(params.name)) throw new RpcError(INVALID_PARAMS, "there is no such tool");
      const args = params.arguments === undefined ? {} : params.arguments;
      if (!isObject(args)) throw new RpcError(INVALID_PARAMS, "arguments must be an object");
      const answer = await tools.call(params.name, args);
      return { content: [{ type: "text", text: answer.text }], ...(answer.structured !== undefined ? { structuredContent: answer.structured } : {}), isError: answer.isError };
    },
  };

  /** One message. A request gets its response; a notification, or a response sent to us, gets nothing. */
  async function one(message, session) {
    if (!isObject(message) || message.jsonrpc !== "2.0") return failure(null, INVALID_REQUEST, "not a JSON-RPC 2.0 message");
    if (typeof message.method !== "string") {
      // This server sends no requests, so a response answers nothing and is dropped.
      if (Object.hasOwn(message, "id") && (Object.hasOwn(message, "result") || Object.hasOwn(message, "error"))) return undefined;
      return failure(null, INVALID_REQUEST, "a message needs a method");
    }
    if (!Object.hasOwn(message, "id")) return undefined;
    if (!isId(message.id)) return failure(null, INVALID_REQUEST, "id must be a string or a number");
    const { id } = message;
    const method = Object.hasOwn(methods, message.method) ? methods[message.method] : undefined;
    if (!method) return failure(id, METHOD_NOT_FOUND, "method not found");
    const params = message.params === undefined ? {} : message.params;
    if (!isObject(params)) return failure(id, INVALID_PARAMS, "params must be an object");
    try {
      return { jsonrpc: "2.0", id, result: await method(params, session) };
    } catch (error) {
      if (error instanceof RpcError) return failure(id, error.code, error.message);
      options.onError?.(error);
      // Why it failed stays in the server's log.
      return failure(id, INTERNAL_ERROR, "internal error");
    }
  }

  /**
   * A parsed message or batch. Gives the response, the list of responses, or undefined when
   * nothing is to be sent back.
   *
   * @param {unknown} value
   * @param {Session} [session]
   */
  async function handle(value, session = {}) {
    if (nestsDeeperThan(value, MAX_DEPTH)) return failure(null, INVALID_REQUEST, `the message nests deeper than ${MAX_DEPTH} levels`);
    if (!Array.isArray(value)) return one(value, session);
    if (!allowsBatches(session.version)) return failure(null, INVALID_REQUEST, `protocol version ${session.version} has no batches`);
    if (value.length === 0) return failure(null, INVALID_REQUEST, "an empty batch");
    if (value.length > MAX_BATCH) return failure(null, INVALID_REQUEST, `a batch holds at most ${MAX_BATCH} messages`);
    const responses = [];
    // One after the other: a batch gets no more of the server at once than a single call.
    for (const message of value) {
      const response = isObject(message) && message.method === "initialize" ? failure(isId(message.id) ? message.id : null, INVALID_REQUEST, "initialize cannot be part of a batch") : await one(message, session);
      if (response !== undefined) responses.push(response);
    }
    return responses.length > 0 ? responses : undefined;
  }

  return {
    info: SERVER_INFO,
    tools: listed,
    handle,
    /** As `handle`, from the text of a message. Text that is not JSON gets a parse error. */
    async handleText(text, session = {}) {
      let value;
      try {
        value = JSON.parse(text);
      } catch {
        return failure(null, PARSE_ERROR, "parse error: the message is not JSON");
      }
      return handle(value, session);
    },
    /** Run a tool without the protocol around it. */
    callTool: (name, args) => methods["tools/call"]({ name, arguments: args }),
    customAnchors: verifier.customAnchors,
  };
}
