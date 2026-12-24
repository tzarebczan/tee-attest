// What the router's tests share: the genuine fixtures, vendors that answer from them, a clock.

import { readFileSync } from "node:fs";
import { loadVectors } from "../../wasm/test/vector-check.js";

const real = new URL("../../spec/vectors/universal/real/", import.meta.url);
export const fixture = (name) => readFileSync(new URL(name, real), "utf8");
export const pemToDer = (pem) => new Uint8Array(Buffer.from(pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, ""), "base64"));
export const hex = (bytes) => Buffer.from(bytes).toString("hex");

export function vector(file, name) {
  const found = loadVectors(file).find((v) => v.name === name);
  if (!found) throw new Error(`no vector ${name} in ${file}`);
  return structuredClone(found);
}

/** Intel's collateral as recorded from Intel's service; `fetched_at` is when it verifies. */
export const intel = JSON.parse(fixture("intel-collateral.json"));
export const TDX_NOW = intel.fetched_at;

/** The genuine Milan report with no certificates, and the genuine TDX quote with no collateral. */
export const milan = vector("snp.json", "real-milan-collateral-missing");
export const tdx = vector("tdx.json", "real-tdx-collateral-missing");
export const MILAN_NOW = milan.host.now;

const need = (kind, product) => milan.expect.needs.find((n) => n.kind === kind && n.product === product).url;
export const urls = {
  vcek: { Milan: need("amd-kds-vcek", "Milan"), Genoa: need("amd-kds-vcek", "Genoa"), Turin: need("amd-kds-vcek", "Turin") },
  chain: { Milan: need("amd-kds-chain", "Milan"), Genoa: need("amd-kds-chain", "Genoa"), Turin: need("amd-kds-chain", "Turin") },
  intel: tdx.expect.needs[0].urls,
};

/** The four answers of Intel's service, put back together from the recorded collateral. */
export function intelAnswers(platform = intel.collateral["near-gateway"]) {
  const chain = (name, value) => ({ [name]: encodeURIComponent(value) });
  return {
    [urls.intel.pck_crl]: () => new Response(Uint8Array.from(platform.pck_crl), { headers: { "content-type": "application/pkix-crl", ...chain("SGX-PCK-CRL-Issuer-Chain", platform.pck_crl_issuer_chain) } }),
    [urls.intel.tcb_info]: () =>
      new Response(`{"tcbInfo":${platform.tcb_info},"signature":"${hex(platform.tcb_info_signature)}"}`, {
        headers: { "content-type": "application/json", ...chain("TCB-Info-Issuer-Chain", platform.tcb_info_issuer_chain) },
      }),
    [urls.intel.qe_identity]: () =>
      new Response(`{"enclaveIdentity":${platform.qe_identity},"signature":"${hex(platform.qe_identity_signature)}"}`, {
        headers: { "content-type": "application/json", ...chain("SGX-Enclave-Identity-Issuer-Chain", platform.qe_identity_issuer_chain) },
      }),
    [urls.intel.root_ca_crl]: () => new Response(Uint8Array.from(platform.root_ca_crl), { headers: { "content-type": "application/pkix-crl" } }),
  };
}

/**
 * Intel's and AMD's services as a fetch, answering from the fixtures. `requests` lists every
 * address asked, in order; `answers` can be changed to make a vendor fail. An address no
 * vendor serves throws, so a test that reaches anywhere else fails.
 */
export function fakeVendors() {
  const requests = [];
  const inits = [];
  const answers = new Map(
    Object.entries({
      ...intelAnswers(),
      [urls.vcek.Milan]: () => new Response(pemToDer(fixture("amd-milan-vcek.pem")), { headers: { "content-type": "application/x-x509-ca-cert" } }),
      [urls.chain.Milan]: () => new Response(fixture("amd-milan-cert-chain.pem"), { headers: { "content-type": "application/x-pem-file" } }),
      [urls.chain.Genoa]: () => new Response(fixture("amd-genoa-cert-chain.pem")),
      [urls.chain.Turin]: () => new Response(fixture("amd-turin-cert-chain.pem")),
    }),
  );
  const fetch = async (input, init) => {
    const url = String(input);
    requests.push(url);
    inits.push(init);
    // A real answer never arrives in the tick it was asked in.
    await new Promise((resolve) => setImmediate(resolve));
    const answer = answers.get(url);
    if (answer) return answer();
    if (new URL(url).hostname === "kdsintf.amd.com") return new Response("no such certificate", { status: 404 });
    throw new Error(`the test's vendors do not serve ${url}`);
  };
  return { fetch, requests, inits, answers, count: (url) => requests.filter((asked) => asked === url).length };
}

export function clockAt(start) {
  const clock = () => clock.now;
  clock.now = start;
  return clock;
}

/** A store over a Map, so a test can read and change what is cached. */
export function mapStore() {
  const entries = new Map();
  return { entries, get: (key) => entries.get(key), set: (key, value) => void entries.set(key, value) };
}

/** POST or GET a router's handler directly, with no socket in between. */
export async function call(router, path, body, init = {}) {
  const request = new Request(`https://router.test${path}`, {
    method: init.method ?? (body === undefined ? "GET" : "POST"),
    headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...init.headers },
    ...(body === undefined ? {} : { body: typeof body === "string" || body instanceof Uint8Array ? body : JSON.stringify(body) }),
  });
  const response = await router.fetch(request);
  const raw = await response.text();
  let parsed;
  try {
    parsed = raw === "" ? undefined : JSON.parse(raw);
  } catch {
    parsed = undefined;
  }
  return { status: response.status, headers: response.headers, body: parsed, raw };
}
