#!/usr/bin/env node
// tee-attest-mcp: a Model Context Protocol server that verifies TEE attestation evidence.
//
//   tee-attest-mcp                      serve one client over stdio (the default)
//   tee-attest-mcp --http [--port 8788] [--host 127.0.0.1] [--allow-origin <origin>]... [--allow-host <name>]...
//
// Environment (a flag wins over its variable):
//   PORT, HOST                     where --http listens (default 127.0.0.1:8788)
//   TEE_ATTEST_MCP_ALLOW_ORIGINS   browser origins that may call --http, comma separated (default none)
//   TEE_ATTEST_MCP_ALLOW_HOSTS     Host names --http answers to, comma separated (default: loopback names when bound to loopback)
//   TEE_ATTEST_POOL                worker threads that verify (default: 0 for stdio, up to 4 for --http)
//   TEE_ATTEST_ANCHORS             JSON: roots in place of the vendors' (tests, a private PKI);
//                                  every verdict under them says trust_anchors "custom" and is never safe_to_send_secrets
//   TEE_ATTEST_PROVIDERS           JSON: a list of provider descriptors to register
//   NEAR_API_KEY, VENICE_API_KEY   the operator's keys for verify_provider's live check
//   TEE_ATTEST_PINS                a file that keeps the measurements verify_provider saw on first use
//
// Standard output belongs to the protocol in stdio mode: everything else is written to standard error.

import { availableParallelism } from "node:os";
import { parseArgs } from "node:util";
import { createCollateralSource } from "@tzarebczan/tee-attest-router";
import { compile, Engine, VerifierPool } from "@tzarebczan/tee-attest-wasm";
import { createMcpServer } from "../src/index.js";
import { createLiveAttest, serveHttp, serveStdio } from "../src/node.js";

const log = (message) => process.stderr.write(`tee-attest-mcp: ${message}\n`);
const USAGE = "usage: tee-attest-mcp [--http [--port 8788] [--host 127.0.0.1] [--allow-origin <origin>]... [--allow-host <name>]...] [--pool <threads>]\n";

function jsonEnv(name) {
  const value = process.env[name];
  if (value === undefined || value === "") return undefined;
  try {
    return JSON.parse(value);
  } catch {
    throw new Error(`${name} is not JSON`);
  }
}

function wholeNumber(value, name) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < 0) throw new Error(`${name} must be a whole number`);
  return number;
}

const list = (flags, variable) => [...(flags ?? []), ...(process.env[variable] ?? "").split(",")].map((entry) => entry.trim()).filter(Boolean);

async function main() {
  const { values } = parseArgs({
    options: {
      http: { type: "boolean", default: false },
      port: { type: "string" },
      host: { type: "string" },
      pool: { type: "string" },
      "allow-origin": { type: "string", multiple: true },
      "allow-host": { type: "string", multiple: true },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    process.stdout.write(USAGE);
    return;
  }

  const anchors = jsonEnv("TEE_ATTEST_ANCHORS");
  const providers = jsonEnv("TEE_ATTEST_PROVIDERS");
  const host = { ...(anchors ? { anchors } : {}), ...(providers ? { providers } : {}) };
  const size = wholeNumber(values.pool ?? process.env.TEE_ATTEST_POOL ?? (values.http ? Math.min(4, availableParallelism()) : 0), "the pool size");

  const module = await compile();
  const engine = Engine.fromModule(module);
  // Fails here, not on the first call, when the registered providers are not valid.
  engine.providers(host);
  const pool = size > 0 ? await VerifierPool.create({ source: module, size }) : undefined;
  const onError = (error) => log(`a call failed: ${error?.message ?? error}`);
  const server = createMcpServer({
    engine,
    ...(pool ? { pool } : {}),
    collateral: createCollateralSource({ fetch: globalThis.fetch }),
    host,
    attest: createLiveAttest({ ...(process.env.TEE_ATTEST_PINS ? { pins: process.env.TEE_ATTEST_PINS } : {}) }),
    apiKeys: { near: process.env.NEAR_API_KEY, venice: process.env.VENICE_API_KEY },
    onError,
  });
  if (anchors) log("WARNING: custom trust anchors are set; verdicts under them say trust_anchors \"custom\", prove nothing about a vendor's hardware and are never safe_to_send_secrets");
  const about = `engine ${engine.version().engine.version}, ${pool ? `pool ${pool.mode} x${pool.size}` : "no pool"}, live checks ${["near", "venice"].filter((id) => (id === "near" ? process.env.NEAR_API_KEY : process.env.VENICE_API_KEY)).join(" and ") || "off (no API key)"}`;

  if (!values.http) {
    const { done } = serveStdio(server, { onError });
    log(`serving on stdio (${about})`);
    await done;
    await pool?.close();
    // The client is gone. A vendor request still under way must not keep the process around.
    setTimeout(() => process.exit(0), 2_000).unref();
    return;
  }

  const allowedOrigins = list(values["allow-origin"], "TEE_ATTEST_MCP_ALLOW_ORIGINS");
  const allowedHosts = list(values["allow-host"], "TEE_ATTEST_MCP_ALLOW_HOSTS");
  const listening = await serveHttp({
    server,
    port: wholeNumber(values.port ?? process.env.PORT ?? 8788, "the port"),
    hostname: values.host ?? process.env.HOST ?? "127.0.0.1",
    allowedOrigins,
    ...(allowedHosts.length > 0 ? { allowedHosts } : {}),
    onError,
  });
  if (allowedOrigins.includes("*")) log("WARNING: every browser origin may call this server (--allow-origin *)");
  log(`listening on ${listening.url} (${about})`);

  let stopping = false;
  const stop = async (signal) => {
    if (stopping) return;
    stopping = true;
    log(`${signal}: finishing the calls under way`);
    // Calls that do not finish in time are dropped with the process.
    setTimeout(() => process.exit(1), 10_000).unref();
    await listening.close();
    await pool?.close();
  };
  process.on("SIGINT", () => stop("SIGINT"));
  process.on("SIGTERM", () => stop("SIGTERM"));
}

main().catch((error) => {
  log(error?.message ?? String(error));
  process.exit(2);
});
