// The server on Node: over stdio, and over HTTP with node:http.

import { listen } from "@tzarebczan/tee-attest-router/node";
import { createMcpHttpHandler } from "./http.js";

export { createLiveAttest } from "./attest.js";
export { serveStdio } from "./stdio.js";

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"]);

/**
 * Serve MCP's Streamable HTTP transport.
 *
 * @param {Parameters<typeof createMcpHttpHandler>[0] & { port?: number, hostname?: string }} options
 *   `hostname` is the address to bind and defaults to 127.0.0.1: reachable from this machine
 *   only. (`host` is the server's own option: the trust anchors and providers.) Bound to a
 *   loopback address, the server answers only to a loopback name in the Host header unless
 *   `allowedHosts` says otherwise. Port 0 picks a free one.
 * @returns {Promise<{ url: string, port: number, close(): Promise<void> }>} `url` is the MCP endpoint.
 */
export async function serveHttp(options) {
  const hostname = options.hostname ?? "127.0.0.1";
  if (typeof hostname !== "string") throw new TypeError("hostname must be a string");
  const allowedHosts = options.allowedHosts ?? (LOOPBACK.has(hostname) ? ["127.0.0.1", "localhost", "[::1]"] : undefined);
  const handler = createMcpHttpHandler({ ...options, allowedHosts });
  const server = await listen(handler, { port: options.port ?? 0, host: hostname, onError: options.onError });
  return { port: server.port, url: `${server.url}${options.path ?? "/mcp"}`, close: () => server.close() };
}
