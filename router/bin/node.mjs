// Serve a fetch handler, (Request) => Promise<Response>, with node:http.

import { createServer } from "node:http";

/**
 * The request body as a Web stream. Cancelling it stops the reading and leaves the socket
 * open, so an answer can still be sent; `discard` then drops what the client still sends.
 */
function bodyOf(req) {
  let data;
  const discard = () => {
    if (data) req.off("data", data);
    req.resume();
  };
  const stream = new ReadableStream({
    start(controller) {
      data = (chunk) => {
        controller.enqueue(new Uint8Array(chunk));
        if (controller.desiredSize <= 0) req.pause();
      };
      req.on("data", data);
      req.once("end", () => {
        try {
          controller.close();
        } catch {
          // Already cancelled by the reader.
        }
      });
      req.once("error", (error) => controller.error(error));
      req.pause();
    },
    pull() {
      req.resume();
    },
    cancel: discard,
  });
  return { stream, discard };
}

function toRequest(req) {
  const url = new URL(req.url ?? "/", "http://localhost");
  const headers = new Headers();
  for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
    try {
      headers.append(req.rawHeaders[i], req.rawHeaders[i + 1]);
    } catch {
      // A header the Fetch API refuses is not passed on.
    }
  }
  if (req.method === "GET" || req.method === "HEAD") return { request: new Request(url, { method: req.method, headers }), discard: () => req.resume() };
  const { stream, discard } = bodyOf(req);
  return { request: new Request(url, { method: req.method, headers, body: stream, duplex: "half" }), discard };
}

/**
 * @param {(request: Request) => Promise<Response>} handler
 * @param {{ port?: number, host?: string, requestTimeoutMs?: number, onError?: (error: unknown) => void }} [options]
 *   `host` defaults to 127.0.0.1: reachable from this machine only. Port 0 picks a free one.
 * @returns {Promise<{ server: import("node:http").Server, port: number, url: string, close(): Promise<void> }>}
 */
export async function listen(handler, options = {}) {
  const host = options.host ?? "127.0.0.1";
  if (typeof host !== "string") throw new TypeError("host must be the address to bind, as a string");
  const server = createServer(async (req, res) => {
    const plain = (status, code, message) => new Response(JSON.stringify({ error: { code, message } }), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
    let response;
    let discard = () => req.resume();
    let incoming;
    try {
      incoming = toRequest(req);
      discard = incoming.discard;
    } catch {
      // An address or a method the Fetch API has no Request for.
      response = plain(400, "unsupported_request", "the request line is not one this server takes");
    }
    try {
      response ??= await handler(incoming.request);
    } catch (error) {
      options.onError?.(error);
      response = plain(500, "internal_error", "the server could not answer");
    }
    try {
      res.statusCode = response.status;
      for (const [name, value] of response.headers) res.setHeader(name, value);
      if (!req.complete) {
        // An answer sent before the whole request was read ends the connection: what is left
        // of the request on it cannot be told apart from a next one.
        res.setHeader("connection", "close");
        discard();
      }
      res.end(response.body ? Buffer.from(await response.arrayBuffer()) : undefined);
    } catch (error) {
      options.onError?.(error);
      res.destroy();
    }
  });
  server.requestTimeout = options.requestTimeoutMs ?? 30_000;
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, host, resolve);
  });
  const { port } = /** @type {import("node:net").AddressInfo} */ (server.address());
  return {
    server,
    port,
    url: `http://${host.includes(":") ? `[${host}]` : host}:${port}`,
    /** Stop accepting, let requests under way finish, then drop idle connections. */
    close() {
      return new Promise((resolve) => {
        server.close(() => resolve());
        server.closeIdleConnections();
      });
    },
  };
}
