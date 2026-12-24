// MCP's Streamable HTTP transport as one Web-standard fetch handler.
//
// POST /mcp takes a JSON-RPC message and answers with application/json. There are no
// sessions and no event streams: GET and DELETE are 405, which the protocol allows.
//
// A browser page must not be able to drive a server on this machine. A page that points a
// name it owns at 127.0.0.1 (DNS rebinding) still sends its own Origin and Host, so both are
// held against allow-lists before anything else is read.

import { createMcpServer, INVALID_REQUEST, PARSE_ERROR, PROTOCOL_VERSIONS } from "./protocol.js";

/** What a request is taken to speak when it does not say: the protocol's own rule. */
const ASSUMED_VERSION = "2025-03-26";

const hostName = (header) =>
  header
    .trim()
    .toLowerCase()
    .replace(/:\d+$/, "");

/** The body as `{ text }`, or why there is none: "too-large", or "unreadable" (not UTF-8, no honest length). */
async function readText(request, max) {
  const declared = request.headers.get("content-length");
  if (declared !== null && !/^\d+$/.test(declared)) return "unreadable";
  if (declared !== null && Number(declared) > max) return "too-large";
  if (!request.body) return { text: "" };
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => {});
      return "too-large";
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  } catch {
    return "unreadable";
  }
}

/**
 * @param {Parameters<typeof createMcpServer>[0] & {
 *   server?: ReturnType<typeof createMcpServer>,
 *   path?: string,
 *   allowedOrigins?: string[],
 *   allowedHosts?: string[],
 *   maxBodyBytes?: number,
 * }} options The server's own options (or a built `server`), and:
 *   `allowedOrigins`: the browser origins that may call ("https://app.example"). Default
 *   none: a request with an Origin header is refused. "*" lets any origin in and so turns the
 *   protection off. `allowedHosts`: the names this server answers to in the Host header
 *   ("127.0.0.1", "localhost"); left out, the Host is not checked.
 * @returns {(request: Request) => Promise<Response>}
 */
export function createMcpHttpHandler(options) {
  const server = options.server ?? createMcpServer(options);
  const path = options.path ?? "/mcp";
  const maxBodyBytes = options.maxBodyBytes ?? 2 * 1024 * 1024;
  const origins = new Set((options.allowedOrigins ?? []).map((origin) => origin.toLowerCase().replace(/\/$/, "")));
  const hosts = options.allowedHosts ? new Set(options.allowedHosts.map((host) => host.toLowerCase())) : undefined;
  const originAllowed = (origin) => origins.has("*") || origins.has(origin.toLowerCase());

  return async function handle(request) {
    const origin = request.headers.get("origin");
    const cors = origin !== null && originAllowed(origin) ? { "access-control-allow-origin": origin, vary: "origin" } : {};
    const json = (status, body, headers = {}) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff", ...cors, ...headers } });
    const refuse = (status, message, headers) => json(status, { jsonrpc: "2.0", id: null, error: { code: INVALID_REQUEST, message } }, headers);

    if (origin !== null && !originAllowed(origin)) return refuse(403, "this origin may not call this server");
    if (hosts) {
      const host = request.headers.get("host");
      if (host === null || !hosts.has(hostName(host))) return refuse(403, "this server does not answer to that host name");
    }
    if (new URL(request.url).pathname !== path) return refuse(404, "not found");
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: { allow: "POST, OPTIONS", ...cors, ...(origin !== null ? { "access-control-allow-methods": "POST, OPTIONS", "access-control-allow-headers": "content-type, accept, mcp-protocol-version", "access-control-max-age": "600" } : {}) },
      });
    }
    // No event stream to open and no session to end.
    if (request.method !== "POST") return refuse(405, "only POST is offered here", { allow: "POST, OPTIONS" });

    const type = (request.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
    if (type !== "application/json") return refuse(415, "the body must be application/json");
    const accept = request.headers.get("accept");
    if (accept !== null && !/(^|[\s,])(application\/json|application\/\*|\*\/\*)/i.test(accept)) return refuse(406, "this server answers with application/json only");
    const stated = request.headers.get("mcp-protocol-version");
    if (stated !== null && !PROTOCOL_VERSIONS.includes(stated)) return refuse(400, `unsupported MCP-Protocol-Version; this server speaks ${PROTOCOL_VERSIONS.join(", ")}`);

    const body = await readText(request, maxBodyBytes);
    if (body === "too-large") return refuse(413, `the message is larger than ${maxBodyBytes} bytes`);
    if (body === "unreadable") return json(400, { jsonrpc: "2.0", id: null, error: { code: PARSE_ERROR, message: "parse error: the message is not JSON" } });

    // Each request stands alone: what it may do follows from the version it states.
    const session = { version: stated ?? ASSUMED_VERSION };
    const answer = await server.handleText(body.text, session);
    if (answer === undefined) return new Response(null, { status: 202, headers: { "cache-control": "no-store", ...cors } });
    // A message that was not a request has no id to answer: the HTTP status says it failed.
    const unanswerable = !Array.isArray(answer) && answer.error && answer.id === null;
    return json(unanswerable ? 400 : 200, answer);
  };
}
