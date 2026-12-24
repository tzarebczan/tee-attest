// Browser end to end: every shared vector through the engine in Chromium.
//
// Two pages are served from the same files. The first has no special headers, so the pool
// must come up in "workers" mode. The second is cross-origin isolated (COOP and COEP), so the
// pool must come up in "shared" mode and drain the batch from a SharedArrayBuffer.
//
//   node e2e/browser.mjs            (CHROMIUM=/path/to/chromium to pick the browser)
//
// playwright-core is taken from js/, so this package keeps no dependencies: run
// `pnpm install` in js/ first.

import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { allVectors, disagreements, inputOf, opOf } from "../test/vector-check.js";

const { chromium } = createRequire(new URL("../../js/package.json", import.meta.url))("playwright-core");

const PAGE = `<!doctype html><meta charset="utf-8"><script type="module">
import { Engine, VerifierPool } from "/js/index.js";
window.run = async (verifies, others) => {
  const out = { isolated: crossOriginIsolated, sharedArrayBuffer: typeof SharedArrayBuffer !== "undefined" };
  const pool = await VerifierPool.create({ size: 4 });
  out.mode = pool.mode;
  out.size = pool.size;
  const started = performance.now();
  out.verdicts = await pool.verifyBatch(verifies);
  out.ms = Math.round(performance.now() - started);
  await pool.close();
  const engine = await Engine.load();
  out.others = others.map(({ op, input }) => engine.call(op, input));
  out.sharedRefused = await VerifierPool.create({ size: 1, mode: "shared" }).then((p) => p.close().then(() => ""), (error) => String(error.message));
  return out;
};
</script>`;

const FILES = { "/js/": new URL("../js/", import.meta.url), "/pkg/": new URL("../pkg/", import.meta.url) };
const TYPES = { js: "text/javascript", wasm: "application/wasm" };

function serve(headers) {
  const server = createServer(async (request, response) => {
    const path = new URL(request.url, "http://localhost").pathname;
    if (path === "/") return response.writeHead(200, { "content-type": "text/html", ...headers }).end(PAGE);
    if (path === "/favicon.ico") return response.writeHead(204, headers).end();
    const root = Object.keys(FILES).find((prefix) => path.startsWith(prefix));
    const name = root && path.slice(root.length);
    if (!name || !/^[a-z_]+\.(js|wasm)$/.test(name)) return response.writeHead(404).end();
    try {
      const body = await readFile(new URL(name, FILES[root]));
      response.writeHead(200, { "content-type": TYPES[name.split(".").pop()], ...headers }).end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  return new Promise((resolve) => server.listen(0, "localhost", () => resolve(server)));
}

const vectors = allVectors();
const verifies = vectors.filter((vector) => opOf(vector) === "verify");
const others = vectors.filter((vector) => opOf(vector) !== "verify");

const pages = [
  { name: "ordinary page", headers: {}, isolated: false, mode: "workers" },
  { name: "cross-origin isolated page", headers: { "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp" }, isolated: true, mode: "shared" },
];

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? "/usr/bin/chromium" });
const failures = [];
try {
  for (const want of pages) {
    const server = await serve(want.headers);
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(String(error)));
    page.on("console", (message) => message.type() === "error" && errors.push(message.text()));
    try {
      await page.goto(`http://localhost:${server.address().port}/`);
      await page.waitForFunction(() => typeof window.run === "function", undefined, { timeout: 30_000 });
      const got = await page.evaluate(
        ([v, o]) => window.run(v, o),
        [verifies.map((vector) => ({ request: vector.request, host: vector.host })), others.map((vector) => ({ op: opOf(vector), input: inputOf(vector) }))],
      );
      const wrong = [];
      if (got.isolated !== want.isolated) wrong.push(`crossOriginIsolated is ${got.isolated}`);
      if (got.mode !== want.mode) wrong.push(`the pool chose "${got.mode}", expected "${want.mode}"`);
      if (got.size !== 4) wrong.push(`the pool has ${got.size} workers`);
      if (want.isolated ? got.sharedRefused !== "" : !got.sharedRefused.includes("cross-origin isolated")) wrong.push(`asking for shared mode: ${JSON.stringify(got.sharedRefused)}`);
      if (got.verdicts.length !== verifies.length) wrong.push(`${got.verdicts.length} verdicts for ${verifies.length} requests`);
      verifies.forEach((vector, index) => wrong.push(...disagreements(vector, got.verdicts[index] ?? {}).map((text) => `${vector.name}: ${text}`)));
      others.forEach((vector, index) => wrong.push(...disagreements(vector, got.others[index] ?? {}).map((text) => `${vector.name}: ${text}`)));
      wrong.push(...errors.map((text) => `page error: ${text}`));
      const passed = got.verdicts.filter((verdict) => verdict.ok).length;
      console.log(`${wrong.length ? "FAIL" : "PASS"} ${want.name}: mode ${got.mode}, ${got.size} workers, ${verifies.length} verifications in ${got.ms} ms (${passed} ok, ${verifies.length - passed} refused), ${others.length} other calls`);
      for (const line of wrong.slice(0, 20)) console.log(`  ${line}`);
      failures.push(...wrong);
    } catch (error) {
      console.log(`FAIL ${want.name}: ${error}`);
      for (const line of errors) console.log(`  page error: ${line}`);
      failures.push(String(error));
    } finally {
      await page.close();
      server.close();
    }
  }
} finally {
  await browser.close();
}
console.log(failures.length ? "FAIL browser end-to-end" : "PASS browser end-to-end");
process.exit(failures.length ? 1 : 0);
