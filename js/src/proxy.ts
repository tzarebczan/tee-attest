// A same-origin relay for the verifiers' outside services, for pages: Intel's
// PCS and NVIDIA's NRAS send no CORS headers. Web-standard Request/Response,
// so it runs in a Cloudflare Worker, Deno, Bun, or Node's fetch-style servers.
//
// The relay is NOT trusted: every byte it returns is signed by Intel or NVIDIA
// and checked in the page. It only fixes reachability. It forwards a fixed set
// of paths to fixed hosts, so it is not an open proxy.
//
//   GET  {prefix}/intel/{sgx|tdx}/certification/v4/...   -> api.trustedservices.intel.com
//   GET  {prefix}/intel/sgx/certification/v4/rootcacrl   -> Intel's root CA CRL, hex (PCCS form)
//   POST {prefix}/nvidia/attest                          -> NRAS /v3/attest/gpu
//   GET  {prefix}/nvidia/jwks                            -> NRAS JWKS
//
// In the page: defaultVerifiers({ dcap: { pccsUrl: `${origin}${prefix}/intel` },
//   nras: { url: `${origin}${prefix}/nvidia/attest`, jwksUrl: `${origin}${prefix}/nvidia/jwks` } })

import { toHex } from "./hex.ts";
import { INTEL_PCS_URL, NRAS_JWKS_URL, NRAS_URL } from "./verifiers.ts";

const INTEL_ROOT_CRL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
const INTEL_PATH = /^\/(sgx|tdx)\/certification\/v4\/(pckcrl|tcb|qe\/identity|rootcacrl)$/;
const PASS_HEADERS = /^(content-type|sgx-|tcb-info-issuer-chain|sgx-enclave-identity-issuer-chain|sgx-pck-crl-issuer-chain)/i;

export function attestationProxy(options: { prefix?: string; fetch?: typeof globalThis.fetch } = {}): (request: Request) => Promise<Response | null> {
  const prefix = (options.prefix ?? "/attestation").replace(/\/$/, "");
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const relay = async (target: string, init?: RequestInit) => {
    const r = await doFetch(target, init);
    const headers = new Headers();
    r.headers.forEach((v, k) => {
      if (PASS_HEADERS.test(k) || k.toLowerCase().includes("issuer-chain")) headers.set(k, v);
    });
    return new Response(await r.arrayBuffer(), { status: r.status, headers });
  };
  return async (request) => {
    const url = new URL(request.url);
    if (!url.pathname.startsWith(`${prefix}/`)) return null;
    const path = url.pathname.slice(prefix.length);
    if (request.method === "GET" && path.startsWith("/intel/")) {
      const rest = path.slice("/intel".length);
      const match = INTEL_PATH.exec(rest);
      if (!match) return new Response("not found", { status: 404 });
      if (match[2] === "rootcacrl") {
        const r = await doFetch(INTEL_ROOT_CRL);
        if (!r.ok) return new Response("upstream", { status: 502 });
        return new Response(toHex(new Uint8Array(await r.arrayBuffer())), { headers: { "content-type": "text/plain" } });
      }
      return relay(`${INTEL_PCS_URL}${rest}${url.search}`);
    }
    if (request.method === "POST" && path === "/nvidia/attest") {
      const body = await request.text();
      if (body.length > 2_000_000) return new Response("too large", { status: 413 });
      return relay(NRAS_URL, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body });
    }
    if (request.method === "GET" && path === "/nvidia/jwks") return relay(NRAS_JWKS_URL);
    return new Response("not found", { status: 404 });
  };
}
