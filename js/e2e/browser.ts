// Browser end-to-end: bundle for the browser, serve it with a same-origin proxy
// (Intel PCS, NVIDIA NRAS, NEAR AI with the key added server-side), drive Chromium.
//   node --env-file=.env e2e/browser.ts
import { createServer } from "node:http";
import { build } from "esbuild";
import { chromium } from "playwright-core";
import { attestationProxy } from "../src/proxy.ts";

const proxy = attestationProxy({ prefix: "/attestation" });

const bundle = await build({ entryPoints: [new URL("browser-entry.ts", import.meta.url).pathname], bundle: true, write: false, platform: "browser", format: "esm", target: "es2022" });
const js = bundle.outputFiles[0]!.text;
let sawPlaintext = false;
let chatBodies = 0;
const upstream: Array<[string, string, Record<string, string>]> = [
  ["/near/v1/", "https://cloud-api.near.ai/v1/", { authorization: `Bearer ${process.env.NEAR_API_KEY}` }],
];
const server = createServer(async (req, res) => {
  if (req.url === "/") return res.end(`<!doctype html><script type="module">${js}</script>`);
  if (req.url!.startsWith("/attestation/")) {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const request = new Request(`http://localhost:4791${req.url}`, { method: req.method, ...(chunks.length ? { body: Buffer.concat(chunks) } : {}) });
    const r = (await proxy(request))!;
    const back: Record<string, string> = {};
    r.headers.forEach((v, k) => (back[k] = v));
    res.writeHead(r.status, back);
    return res.end(Buffer.from(await r.arrayBuffer()));
  }
  const route = upstream.find(([prefix]) => req.url!.startsWith(prefix));
  if (!route) return res.writeHead(404).end();
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  if (req.url!.includes("chat/completions")) {
    chatBodies++;
    if (body?.toString().includes("MARMALADE")) sawPlaintext = true;
  }
  const headers: Record<string, string> = { ...route[2] };
  for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string" && !["host", "connection", "content-length", "origin", "referer", "authorization"].includes(k) && !k.startsWith("sec-")) headers[k] = v;
  const target = route[1] + req.url!.slice(route[0].length);
  const r = await fetch(target, { method: req.method, headers, ...(body ? { body } : {}) });
  // Intel PCS sends issuer chains in response headers: forward them all, minus transfer framing.
  const back: Record<string, string> = {};
  r.headers.forEach((v, k) => {
    if (!["content-encoding", "content-length", "transfer-encoding", "connection"].includes(k)) back[k] = v;
  });
  res.writeHead(r.status, back);
  // Bytes pass through unchanged, so the enclave's signature still covers them.
  res.end(Buffer.from(await r.arrayBuffer()));
});
await new Promise<void>((resolve) => server.listen(4791, "localhost", resolve));
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM ?? "/usr/bin/chromium" });
const page = await browser.newPage();
const errors: string[] = [];
page.on("pageerror", (e) => errors.push(String(e)));
await page.goto("http://localhost:4791/");
await page.waitForFunction(() => typeof (window as never as { run?: unknown }).run === "function");
let result: Record<string, any> = {};
let failure = "";
try {
  result = await page.evaluate(() => (window as never as { run: () => Promise<Record<string, unknown>> }).run());
} catch (error) {
  failure = String(error);
}
await browser.close();
server.close();
console.log(JSON.stringify({ result, chatBodies, sawPlaintext, errors, failure }, null, 2));
const ok = !failure && result.attest?.trusted >= 2 && result.chat?.binding === "exact" && chatBodies === 1 && !sawPlaintext;
console.log(ok ? "PASS browser end-to-end" : "FAIL browser end-to-end");
process.exit(ok ? 0 : 1);
