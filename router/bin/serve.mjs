#!/usr/bin/env node
// tee-attest-router: the verification router as a Node server.
//
//   tee-attest-router [--port 8787] [--host 127.0.0.1] [--pool 4] [--allow-origin "*"] [--issuer name]
//
// Environment (a flag wins over its variable):
//   PORT, HOST                 where to listen (default 127.0.0.1:8787)
//   TEE_ATTEST_POOL            worker threads that verify (default: up to 4; 0 verifies on the main thread)
//   TEE_ATTEST_ALLOW_ORIGIN    the access-control-allow-origin to send (default *)
//   TEE_ATTEST_RECEIPT_KEY     a private Ed25519 JWK as JSON; when set, receipts are signed
//   TEE_ATTEST_RECEIPT_ISSUER  the `iss` of receipts
//   TEE_ATTEST_ANCHORS         JSON: roots in place of the vendors' (tests, a private PKI);
//                              every verdict under them says trust_anchors "custom"
//   TEE_ATTEST_PROVIDERS       JSON: a list of provider descriptors to register
//   TEE_ATTEST_GENERATE_KEY=1  print a new receipt key and exit

import { availableParallelism } from "node:os";
import { parseArgs } from "node:util";
import { compile, Engine, VerifierPool } from "@tzarebczan/tee-attest-wasm";
import { createCollateralSource, createRouter, generateReceiptKey, importReceiptKey } from "../src/index.js";
import { listen } from "./node.mjs";

const log = (message) => process.stderr.write(`tee-attest-router: ${message}\n`);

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

async function main() {
  const { values } = parseArgs({
    options: {
      port: { type: "string" },
      host: { type: "string" },
      pool: { type: "string" },
      "allow-origin": { type: "string" },
      issuer: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    process.stdout.write("usage: tee-attest-router [--port 8787] [--host 127.0.0.1] [--pool 4] [--allow-origin *] [--issuer name]\n");
    return;
  }
  if (process.env.TEE_ATTEST_GENERATE_KEY === "1") {
    const key = await generateReceiptKey();
    process.stdout.write(`${JSON.stringify(key.privateJwk)}\n`);
    log(`a new receipt key, kid ${key.kid}: keep the line on stdout secret and set it as TEE_ATTEST_RECEIPT_KEY`);
    return;
  }

  const port = wholeNumber(values.port ?? process.env.PORT ?? 8787, "the port");
  const host = values.host ?? process.env.HOST ?? "127.0.0.1";
  const size = wholeNumber(values.pool ?? process.env.TEE_ATTEST_POOL ?? Math.min(4, availableParallelism()), "the pool size");
  const anchors = jsonEnv("TEE_ATTEST_ANCHORS");
  const providers = jsonEnv("TEE_ATTEST_PROVIDERS");
  const receiptKey = process.env.TEE_ATTEST_RECEIPT_KEY ? await importReceiptKey(process.env.TEE_ATTEST_RECEIPT_KEY) : undefined;

  const module = await compile();
  const engine = Engine.fromModule(module);
  const pool = await VerifierPool.create({ source: module, size });
  const router = createRouter({
    engine,
    pool,
    collateral: createCollateralSource({ fetch: globalThis.fetch }),
    host: { ...(anchors ? { anchors } : {}), ...(providers ? { providers } : {}) },
    allowOrigin: values["allow-origin"] ?? process.env.TEE_ATTEST_ALLOW_ORIGIN ?? "*",
    ...(receiptKey ? { receipts: { ...receiptKey, issuer: values.issuer ?? process.env.TEE_ATTEST_RECEIPT_ISSUER } } : {}),
    onError: (error) => log(`a request failed: ${error?.message ?? error}`),
  });
  // Fails here, not on the first request, when the registered providers are not valid.
  engine.providers({ ...(anchors ? { anchors } : {}), ...(providers ? { providers } : {}) });

  const server = await listen(router.fetch, { port, host, onError: (error) => log(`a request failed: ${error?.message ?? error}`) });
  if (anchors) log("WARNING: custom trust anchors are set; verdicts under them say trust_anchors \"custom\" and prove nothing about a vendor's hardware");
  log(`listening on ${server.url} (engine ${engine.version().engine.version}, pool ${pool.mode} x${pool.size}, receipts ${receiptKey ? `on, kid ${receiptKey.kid}` : "off"})`);

  let stopping = false;
  const stop = async (signal) => {
    if (stopping) return;
    stopping = true;
    log(`${signal}: finishing the requests under way`);
    // Requests that do not finish in time are dropped with the process.
    setTimeout(() => process.exit(1), 10_000).unref();
    await server.close();
    await pool.close();
  };
  process.on("SIGINT", () => stop("SIGINT"));
  process.on("SIGTERM", () => stop("SIGTERM"));
}

main().catch((error) => {
  log(error?.message ?? String(error));
  process.exit(2);
});
