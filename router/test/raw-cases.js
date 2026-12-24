// Exercise the same Desk-shaped requests and bytes in Node and in workerd.
import assert from "node:assert/strict";
import { fakeVendors, intel, urls } from "./helpers.js";

export const route = "/v1/collateral";
export const rawPath = (url) => `${route}?${new URLSearchParams({ url })}`;
export const crl = urls.chain.Milan.replace("cert_chain", "crl");
const pcs = "https://api.trustedservices.intel.com/sgx/certification/v4";
const certs = "https://certificates.trustedservices.intel.com";
const amd = "https://kdsintf.amd.com";
const chip = `${amd}/vcek/v1/Turin/1249069ca70f0fad`;
const vcek = `${chip}?blSPL=2&ucodeSPL=4`;
const vlekChain = urls.chain.Milan.replace("vcek", "vlek");
const vlekCrl = crl.replace("vcek", "vlek");
export const issuer = encodeURIComponent(intel.collateral["near-gateway"].tcb_info_issuer_chain);
const pck = `${pcs}/pckcert?qeid=abab&encrypted_ppid=${"a".repeat(768)}&cpusvn=${"0".repeat(32)}&pcesvn=0001&pceid=0000`;

export function rawVendors() {
  const vendors = fakeVendors();
  const { answers } = vendors;
  // Use recorded CRL framing for AMD too. Only shape and transport are checked here.
  answers.set(crl, answers.get(urls.intel.root_ca_crl));
  answers.set(vcek, answers.get(urls.vcek.Milan));
  answers.set(vlekChain, answers.get(urls.chain.Milan));
  answers.set(vlekCrl, answers.get(crl));
  const root = intel.collateral["near-gateway"].tcb_info_issuer_chain.split("-----END CERTIFICATE-----")[1].trim() + "\n-----END CERTIFICATE-----\n";
  const pem = `-----BEGIN X509 CRL-----\n${Buffer.from(intel.collateral["near-gateway"].root_ca_crl).toString("base64")}\n-----END X509 CRL-----\n`;
  answers.set(`${certs}/Intel_SGX_Provisioning_Certification_RootCA.pem`, () => new Response(root));
  answers.set(`${certs}/IntelSGXRootCA.crl`, () => new Response(pem));
  answers.set(`${pcs}/pckcrl?ca=processor`, () => new Response(pem, { headers: { "SGX-PCK-CRL-Issuer-Chain": issuer } }));
  answers.set(pck, () => new Response(root, { headers: { "SGX-PCK-Certificate-Issuer-Chain": issuer } }));
  const json = (member, header) => () => new Response(`{ "${member}": { "id" : "TDX", "version":3, "issueDate":"2026-01-01T00:00:00Z", "nextUpdate":"2099-01-01T00:00:00Z" }, "signature":"${"ab".repeat(64)}" }\n`, {
    headers: { [header]: issuer, "content-type": "application/json; charset=utf-8", "set-cookie": "ignore", "x-private": "ignore" },
  });
  answers.set(urls.intel.tcb_info, json("tcbInfo", "TCB-Info-Issuer-Chain"));
  answers.set(`${pcs}/tcb?fmspc=00806f050000&update=early`, json("tcbInfo", "SGX-TCB-Info-Issuer-Chain"));
  answers.set(urls.intel.qe_identity, json("enclaveIdentity", "SGX-Enclave-Identity-Issuer-Chain"));
  return vendors;
}

export const targets = [
  urls.vcek.Milan, urls.chain.Milan, crl, vcek, vlekChain, vlekCrl, ...Object.values(urls.intel),
  `${pcs}/tcb?fmspc=00806f050000&update=early`, `${pcs}/pckcrl?ca=processor`, pck,
  `${certs}/Intel_SGX_Provisioning_Certification_RootCA.pem`, `${certs}/IntelSGXRootCA.crl`,
];

export async function checkBytes(response, expected, origin) {
  assert.equal(response.status, 200, response.status === 200 ? undefined : await response.text());
  assert.equal(response.headers.get("access-control-allow-origin"), origin);
  assert.equal(response.headers.get("content-type"), expected.headers.get("content-type"));
  for (const [name, value] of expected.headers) {
    if (!name.endsWith("-issuer-chain")) continue;
    assert.equal(response.headers.get(name), value);
    assert.ok(response.headers.get("access-control-expose-headers").includes(name));
  }
  assert.equal(response.headers.has("set-cookie"), false);
  assert.equal(response.headers.has("x-private"), false);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), new Uint8Array(await expected.arrayBuffer()));
}

export async function checkCold(get, vendors, origin) {
  for (const url of targets) {
    const count = url === urls.vcek.Milan ? 50 : 1;
    await Promise.all(Array.from({ length: count }, async () => {
      const response = await get(rawPath(url));
      await checkBytes(response, vendors.answers.get(url)(), origin);
      assert.match(response.headers.get("cache-control"), /^public, max-age=[1-9]\d*$/);
    }));
    await checkBytes(await get(rawPath(url)), vendors.answers.get(url)(), origin);
    assert.equal(vendors.count(url), 1, url);
  }
  await checkBytes(await get(rawPath(`${chip.replace("1249069ca70f0fad", "1249069CA70F0FAD")}?ucodeSPL=4&blSPL=2`)), vendors.answers.get(vcek)(), origin);
  assert.equal(vendors.requests.length, targets.length);
}

export async function checkRejected(get, vendors) {
  const before = vendors.requests.length;
  const invalid = [
    "", "not a URL", crl.replace("https:", "http:"), crl.replace("https:", "file:"),
    ...["example.org", "kdsintf.amd.com.example.org", "u:p@kdsintf.amd.com", "@kdsintf.amd.com",
      "kdsintf.amd.com:443", "kdsintf.amd.com:8443", "kdsintf.amd.com:", "kdsintf.amd.com."].map((host) => crl.replace("kdsintf.amd.com", host)),
    ...["../Milan/", "%2e%2E/Milan/", ".%2e/Milan/", "a/../", "./", "\\", "%5c", "%252e/", "\n"].map((part) => crl.replace("/crl", `/${part}crl`)),
    crl + "#", crl + "#fragment", crl + "?", crl + "?a=b", crl + "/", vcek.replace("vcek", "vlek"),
    vlekCrl.replace("Milan", "Unknown"), vlekCrl + "?blSPL=2", vlekChain.replace("vlek", "VLEK"),
    crl.replace("Milan", "Unknown"), chip, chip + "?blSPL=01", chip + "?blSPL=256", chip + "?blSPL=-1",
    vcek + "&blSPL=1", vcek + "&a=b", vcek + "%26a=b", vcek + "&", vcek.replace("blSPL", "constructor"),
    pcs + "/tcb", pcs + "/tcb?fmspc=1234", urls.intel.tcb_info + "&fmspc=00806f050000",
    urls.intel.tcb_info + "&update=other", pcs + "/qe/identity?url=abc", pcs + "/pckcert?cpusvn=0",
    pcs + "/pckcrl?ca=other", pcs + "/pckcrl?ca=platform&encoding=html", pcs + "/arbitrary",
    pcs.replace("v4", "v3") + "/qe/identity", certs + "/other.pem", urls.intel.root_ca_crl + "?x=y",
  ];
  for (const path of [route, route + "?other=x", rawPath(crl) + "&url=x", rawPath(crl) + "&other=x", ...invalid.map(rawPath)]) {
    const response = await get(path);
    assert.equal(response.status, 400, path);
    assert.equal((await response.json()).error.code, "unsupported_request");
  }
  assert.equal(vendors.requests.length, before);
}
