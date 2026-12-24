// What the MCP tests share: the genuine vectors, an official SDK client, and a raw line client.

import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { vector } from "../../router/test/helpers.js";

export { clockAt, fakeVendors, MILAN_NOW, TDX_NOW, urls, vector } from "../../router/test/helpers.js";

export const BIN = fileURLToPath(new URL("../bin/tee-attest-mcp.mjs", import.meta.url));
export const PRELOAD = fileURLToPath(new URL("./preload.mjs", import.meta.url));
export const VERIFIED = "VERIFIED";
export const NOT_VERIFIED = "NOT VERIFIED — do not send secrets";

/** The genuine AMD Milan report with its certificates, as a request; and the same report changed by one byte. */
export const milanOk = () => vector("snp.json", "real-milan-vcek").request;
export const milanTampered = () => vector("snp.json", "real-milan-tampered-measurement").request;
export const milanBare = () => vector("snp.json", "real-milan-collateral-missing").request;
export const tdxBare = () => vector("tdx.json", "real-tdx-collateral-missing").request;
/** A report signed under a root made for the tests, with that root as the host's anchor. */
export const synthetic = () => vector("snp.json", "synthetic-milan-vcek");
export const nitro = () => vector("nitro.json", "real-nitro-nonce");

export const newClient = () => new Client({ name: "tee-attest-mcp-tests", version: "0.0.0" });

export const textOf = (result) => result.content.map((block) => block.text).join("\n");

/**
 * Every string inside `value` longer than any digest (SHA-512 is 128 hex characters): the
 * quotes, reports, documents and certificates a text block must never repeat.
 */
export function longStrings(value, found = []) {
  if (typeof value === "string" && value.length > 128) found.push(value);
  else if (Array.isArray(value)) for (const item of value) longStrings(item, found);
  else if (value && typeof value === "object") for (const item of Object.values(value)) longStrings(item, found);
  return found;
}

/**
 * The command, spoken to by hand: `send` writes one line, `next` gives the next message it
 * wrote. `stop` closes its input and gives the exit code and everything it wrote.
 */
export function rawStdio({ env = {}, args = [], preload = true, now } = {}) {
  const child = spawn(process.execPath, [...(preload ? ["--import", PRELOAD] : []), BIN, ...args], {
    env: { PATH: process.env.PATH, ...(now === undefined ? {} : { TEE_ATTEST_TEST_NOW: String(now) }), ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const lines = [];
  const waiting = [];
  let stdout = "";
  let stderr = "";
  let buffered = "";
  child.stdout.setEncoding("utf8").on("data", (chunk) => {
    stdout += chunk;
    buffered += chunk;
    for (let end = buffered.indexOf("\n"); end !== -1; end = buffered.indexOf("\n")) {
      const line = buffered.slice(0, end);
      buffered = buffered.slice(end + 1);
      const waiter = waiting.shift();
      if (waiter) waiter(line);
      else lines.push(line);
    }
  });
  child.stderr.setEncoding("utf8").on("data", (chunk) => {
    stderr += chunk;
  });
  const exited = once(child, "exit");
  return {
    child,
    send: (line) => child.stdin.write(Buffer.isBuffer(line) ? Buffer.concat([line, Buffer.from("\n")]) : typeof line === "string" ? `${line}\n` : `${JSON.stringify(line)}\n`),
    async next() {
      const line = lines.length > 0 ? lines.shift() : await new Promise((resolve) => waiting.push(resolve));
      return JSON.parse(line);
    },
    pending: () => lines.length,
    async stop() {
      child.stdin.end();
      const [code, signal] = await exited;
      return { code, signal, stdout, stderr };
    },
    stderr: () => stderr,
  };
}
