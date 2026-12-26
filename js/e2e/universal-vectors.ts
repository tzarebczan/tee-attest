// Regenerate spec/vectors/universal/*.json (spec/UNIVERSAL.md §12).
//
// Every vector is one engine call and the verdict the spec demands for it. The expectations
// below are written by hand from the spec; the engine (the WebAssembly build) is then run on
// each vector and the generator stops if it disagrees, so a vector file is never written from
// whatever an implementation happened to answer.
//
// Genuine evidence is read from spec/vectors/universal/real/ (see SOURCES.md there). Synthetic
// evidence is signed with keys made in this run and thrown away: regenerating gives new keys,
// new signatures and the same expectations.
//
// Run from js/, after building wasm/ (see wasm/README.md):  node e2e/universal-vectors.ts

import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import * as tls from "node:tls";
import {
  amdAuthorities, ascii, base64, cat, cbor, certTable, certificate, channelV1, coseSign1, filled, GUID, hex, name, nitroAuthorities, nitroDocument, nitroLeaf, nitroPayload, nitroPcrs,
  pem, sha256, sha512, SNP_POLICY, snpReportBody, snpSign, spkiSha256, tcbBytes, unhex, unknownCriticalExtension, vcekCertificate, vlekCertificate, caExtensions,
  dstackEventLog, dstackRtmr3, intelShapedAuthorities, pssAlgorithm, signatureAlgorithm, TD, tpmBoot,
  type CborValue, type DstackEvent, type NitroFields, type Product, type SnpReportFields, type Tcb,
} from "./synthetic.ts";

const dir = new URL("../../spec/vectors/universal/", import.meta.url);
const real = (file: string) => readFileSync(new URL(`real/${file}`, dir), "utf8");

// ---------- the engine under test ----------

const wasm = new WebAssembly.Instance(new WebAssembly.Module(readFileSync(new URL("../../wasm/pkg/tee_attest.wasm", import.meta.url))), {}).exports as unknown as {
  memory: WebAssembly.Memory;
  tee_attest_alloc(length: number): number;
  tee_attest_free(pointer: number, length: number): void;
  tee_attest_call(op: number, opLength: number, input: number, inputLength: number): bigint;
};
function engine(op: string, input: unknown): Record<string, any> {
  const write = (text: string): [number, number] => {
    const bytes = new TextEncoder().encode(text);
    const pointer = wasm.tee_attest_alloc(bytes.length);
    new Uint8Array(wasm.memory.buffer).set(bytes, pointer);
    return [pointer, bytes.length];
  };
  const [op_, opLength] = write(op);
  const [in_, inLength] = write(JSON.stringify(input));
  const packed = wasm.tee_attest_call(op_, opLength, in_, inLength);
  wasm.tee_attest_free(op_, opLength);
  wasm.tee_attest_free(in_, inLength);
  const [pointer, length] = [Number(packed >> 32n), Number(packed & 0xffffffffn)];
  const text = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, pointer, length));
  wasm.tee_attest_free(pointer, length);
  return JSON.parse(text);
}

// ---------- vectors ----------

type Outcome = "pass" | "fail" | "optional";
type Expectation = {
  result: "ok" | "attestation_rejected" | "measurements_changed" | "workload_digest_missing" | "workload_digest_mismatch" | "evidence_malformed" | "unsupported_request" | "verifier_unavailable";
  hardware?: string;
  binding?: string;
  trust_anchors?: "production" | "custom";
  workload_digest?: string;
  /** Every check of the verdict, in order. */
  checks?: [string, Outcome][];
  /** Facts that must be exactly these. */
  facts?: Record<string, unknown>;
  measurements?: Record<string, string>;
  /** For `verifier_unavailable` and `inspect`: exactly what the host must fetch. */
  needs?: unknown[];
  /** For other operations: the whole answer. */
  value?: unknown;
};
type Vector = { name: string; description: string; op?: string; request?: unknown; host?: unknown; input?: unknown; expect: Expectation };

const files = new Map<string, { description: string; vectors: Vector[] }>();
let problems = 0;

function check(vector: Vector) {
  const op = vector.op ?? "verify";
  const answer = engine(op, vector.input ?? { request: vector.request, host: vector.host });
  const expect = vector.expect;
  const differ = (what: string, got: unknown, want: unknown) => {
    if (JSON.stringify(got) !== JSON.stringify(want)) {
      problems++;
      console.error(`\n✗ ${vector.name}: ${what}\n    want ${JSON.stringify(want)}\n    got  ${JSON.stringify(got)}\n    ${JSON.stringify(answer.error ?? answer.checks?.filter((c: any) => !c.ok).map((c: any) => `${c.name}: ${c.detail}`)).slice(0, 600)}`);
    }
  };
  if (op === "verify") {
    differ("result", answer.result, expect.result);
    differ("ok", answer.ok, expect.result === "ok");
    if (expect.checks) differ("checks", answer.checks.map((c: any) => [c.name, c.ok ? "pass" : c.optional ? "optional" : "fail"]), expect.checks);
    for (const key of ["hardware", "binding", "trust_anchors", "workload_digest"] as const) if (expect[key] !== undefined) differ(key, answer[key], expect[key]);
    for (const [key, value] of Object.entries(expect.facts ?? {})) differ(`facts.${key}`, answer.facts?.[key], value);
    for (const [key, value] of Object.entries(expect.measurements ?? {})) differ(`measurements.${key}`, answer.measurements?.[key], value);
    if (expect.needs) differ("needs", answer.error?.needs, expect.needs);
    if (["evidence_malformed", "unsupported_request", "verifier_unavailable"].includes(expect.result)) {
      differ("error.code", answer.error?.code, expect.result);
      differ("checks of an error", answer.checks, []);
    } else differ("error", answer.error, undefined);
    if (answer.ok !== true) differ("workload_digest of a verdict that is not ok", answer.workload_digest, undefined);
  } else if (op === "inspect") {
    if (expect.result === "ok") {
      differ("verified", answer.verified, false);
      for (const key of ["hardware", "binding"] as const) if (expect[key] !== undefined) differ(key, answer[key], expect[key]);
      for (const [key, value] of Object.entries(expect.facts ?? {})) differ(`summary.${key}`, answer.summary?.[key], value);
      if (expect.needs) differ("needs", answer.needs, expect.needs);
    } else differ("error.code", answer.error?.code, expect.result);
  } else if (expect.result === "ok") differ("value", answer, expect.value);
  else differ("error.code", answer.error?.code, expect.result);
}

function suite(file: string, description: string) {
  const entry = { description, vectors: [] as Vector[] };
  files.set(file, entry);
  return (vector: Vector) => {
    if (entry.vectors.some((v) => v.name === vector.name)) throw new Error(`duplicate vector ${vector.name}`);
    check(vector);
    entry.vectors.push(vector);
  };
}

const checks = (names: string, o: { fail?: string[]; optional?: string[] } = {}): [string, Outcome][] =>
  names.split(" ").map((n) => [n, o.fail?.includes(n) ? "fail" : o.optional?.includes(n) ? "optional" : "pass"]);
const rejectedQuote: [string, Outcome][] = [["quote", "fail"]];
const flip = (bytes: Uint8Array, at: number): Uint8Array => {
  const copy = bytes.slice();
  copy[at] = copy[at]! ^ 0x01;
  return copy;
};
const ANY = { measurements: "any" } as const;

/** 2026-12-24T00:00:00Z: the time the synthetic evidence and the genuine AMD evidence verify at. */
const NOW = 1798070400;
const DAY = 86400;
const validity = { notBefore: NOW - 30 * DAY, notAfter: NOW + 3650 * DAY };

// =====================================================================================
// AMD SEV-SNP
// =====================================================================================
{
  const vector = suite(
    "snp.json",
    "AMD SEV-SNP attestation reports (UNIVERSAL §4.2). `real-*` vectors are a genuine report from an AMD Milan processor with AMD's own certificates, verified against the production root pins. `synthetic-*` vectors are reports in the real format signed by a throwaway chain; the host of those vectors pins that chain's root, which the verdict reports as trust_anchors \"custom\".",
  );
  const SNP = "quote tcb no-debug guest-policy report-data measurements";

  // ----- genuine Milan -----
  const report = unhex(real("amd-milan-report.hex").trim());
  const vcek = real("amd-milan-vcek.pem");
  const chain = real("amd-milan-cert-chain.pem");
  const reportData = hex(report.slice(0x50, 0x90));
  const measurement = hex(report.slice(0x90, 0xc0));
  const chipId = hex(report.slice(0x1a0, 0x1e0));
  const evidence = (body: Uint8Array = report, certs: string[] = [vcek, chain]) => ({ snp: { report: hex(body), certs } });
  const host = { now: NOW };

  vector({
    name: "real-milan-vcek",
    description: "A genuine Milan report, its VCEK certificate and AMD's Milan chain, with the report data the caller expects.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: ANY },
    host,
    expect: {
      result: "ok",
      hardware: "sev-snp",
      binding: "raw",
      trust_anchors: "production",
      checks: checks(SNP),
      facts: { version: 2, product: "Milan", signer: "vcek", product_name: "Milan-B0", policy: "0x0000000000030000", vmpl: 0, guest_svn: 0, reported_tcb: { bootloader: 3, tee: 0, snp: 8, microcode: 115 }, report_data: reportData, chip_id: chipId },
      measurements: { measurement, host_data: "00".repeat(32), family_id: "00".repeat(16), image_id: "00".repeat(16), id_key_digest: "00".repeat(48), author_key_digest: "00".repeat(48) },
    },
  });
  vector({
    name: "real-milan-certs-as-collateral",
    description: "The same report alone as evidence; a host fetched the certificates and passes them as collateral. Collateral is verified like evidence, so the verdict is the same.",
    request: { provider: "gcp-cvm", evidence: { snp: { report: base64(report) } }, expect: { report_data: reportData }, policy: ANY, collateral: { snp_certs: [chain, vcek] } },
    host,
    expect: { result: "ok", trust_anchors: "production", checks: checks(SNP) },
  });
  vector({
    name: "real-milan-collateral-missing",
    description: "The report with no certificates. Not a rejection: the engine says what to fetch from AMD. A version 2 report does not name its processor, so every product is a candidate.",
    request: { provider: "gcp-cvm", evidence: { snp: { report: hex(report) } }, expect: { report_data: reportData }, policy: ANY },
    host,
    expect: {
      result: "verifier_unavailable",
      needs: ["Milan", "Genoa", "Turin"].flatMap((product) => [
        {
          kind: "amd-kds-vcek",
          product,
          url: product === "Turin" ? `https://kdsintf.amd.com/vcek/v1/Turin/${chipId.slice(0, 16)}?fmcSPL=3&blSPL=0&teeSPL=0&snpSPL=0&ucodeSPL=115` : `https://kdsintf.amd.com/vcek/v1/${product}/${chipId}?blSPL=3&teeSPL=0&snpSPL=8&ucodeSPL=115`,
        },
        { kind: "amd-kds-chain", product, url: `https://kdsintf.amd.com/vcek/v1/${product}/cert_chain` },
      ]),
    },
  });
  vector({
    name: "real-milan-chain-missing",
    description: "The report and its VCEK but not AMD's chain: only the chain is asked for.",
    request: { provider: "gcp-cvm", evidence: evidence(report, [vcek]), expect: { report_data: reportData }, policy: ANY },
    host,
    expect: { result: "verifier_unavailable", needs: ["Milan", "Genoa", "Turin"].map((product) => ({ kind: "amd-kds-chain", product, url: `https://kdsintf.amd.com/vcek/v1/${product}/cert_chain` })) },
  });
  vector({
    name: "real-milan-vcek-partial-chain",
    description: "A VCEK and one issuer still need the AMD chain.",
    request: { provider: "gcp-cvm", evidence: evidence(report, [vcek, chain.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----"]), expect: { report_data: reportData }, policy: ANY },
    host,
    expect: { result: "verifier_unavailable", hardware: "sev-snp", binding: "raw", trust_anchors: "production", needs: ["Milan", "Genoa", "Turin"].map((product) => ({ kind: "amd-kds-chain", product, url: `https://kdsintf.amd.com/vcek/v1/${product}/cert_chain` })) },
  });
  vector({
    name: "real-milan-inspect",
    description: "inspect reads a report without verifying anything: the answer says verified false and lists what a verification would need.",
    op: "inspect",
    request: { provider: "gcp-cvm", evidence: evidence(report, [vcek, chain]) },
    host,
    expect: { result: "ok", hardware: "sev-snp", binding: "raw", facts: { version: 2, signer: "vcek", measurement, report_data: reportData }, needs: [] },
  });
  vector({
    name: "real-milan-wrong-report-data",
    description: "A genuine report that carries other report data than the caller expects: a replay, or evidence for somebody else.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: "11".repeat(64) }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["report-data"] }) },
  });
  vector({
    name: "real-milan-no-expectation",
    description: "No expected report data at all. Genuine hardware bound to nothing the caller chose is rejected.",
    request: { provider: "gcp-cvm", evidence: evidence(), policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["report-data"] }) },
  });
  vector({
    name: "real-milan-tampered-measurement",
    description: "One bit of the launch measurement changed after signing.",
    request: { provider: "gcp-cvm", evidence: evidence(flip(report, 0x90)), expect: { report_data: reportData }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote, trust_anchors: "production" },
  });
  vector({
    name: "real-milan-tampered-report-data",
    description: "The report data rewritten to what the caller expects, without AMD's key: the signature no longer holds.",
    request: { provider: "gcp-cvm", evidence: evidence(cat(report.slice(0, 0x50), filled(64, 0x11), report.slice(0x90))), expect: { report_data: "11".repeat(64) }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-milan-tampered-signature",
    description: "One bit of the signature changed.",
    request: { provider: "gcp-cvm", evidence: evidence(flip(report, 0x2a0 + 5)), expect: { report_data: reportData }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-milan-debug-bit-forged",
    description: "The policy's debug bit cleared or set after signing changes signed bytes: the quote fails before any policy is read.",
    request: { provider: "gcp-cvm", evidence: evidence(flip(report, 0x0a)), expect: { report_data: reportData }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-milan-turin-certificates",
    description: "A genuine Milan report with a genuine Turin VCEK and Turin chain: real AMD certificates, but not this report's.",
    request: { provider: "gcp-cvm", evidence: evidence(report, [real("amd-turin-vcek.pem"), real("amd-turin-cert-chain.pem")]), expect: { report_data: reportData }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-milan-genoa-chain",
    description: "The Milan VCEK with AMD's Genoa chain: the pinned root is there, the VCEK's issuer is not.",
    request: { provider: "gcp-cvm", evidence: evidence(report, [vcek, real("amd-genoa-cert-chain.pem")]), expect: { report_data: reportData }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-milan-before-certificate-validity",
    description: "The same evidence judged at a time before the VCEK certificate was issued (2023-04-03).",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: ANY },
    host: { now: 1672531200 },
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-milan-after-certificate-validity",
    description: "The same evidence judged after the VCEK certificate expired (2030-04-03).",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: ANY },
    host: { now: 1903910400 },
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-milan-measurement-allowed",
    description: "An allow rule that names this launch measurement.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: { measurements: { allow: [{ measurement: "ff".repeat(48) }, { measurement: `0x${measurement.toUpperCase()}`, host_data: "00".repeat(32) }] } } },
    host,
    expect: { result: "ok", checks: checks(SNP) },
  });
  vector({
    name: "real-milan-measurement-not-allowed",
    description: "Genuine hardware running software the policy does not list: every check passes but measurements.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: { measurements: { allow: [{ measurement: "ff".repeat(48) }] } } },
    host,
    expect: { result: "measurements_changed", checks: checks(SNP, { fail: ["measurements"] }) },
  });
  vector({
    name: "real-milan-no-measurement-policy",
    description: "A request that says nothing about software. Accepting any software has to be asked for; silence fails.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData } },
    host,
    expect: { result: "measurements_changed", checks: checks(SNP, { fail: ["measurements"] }) },
  });
  vector({
    name: "real-milan-tcb-at-minimum",
    description: "A minimum TCB equal to the reported one.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: { ...ANY, snp: { min_tcb: { bootloader: 3, tee: 0, snp: 8, microcode: 115 } } } },
    host,
    expect: { result: "ok", checks: checks(SNP) },
  });
  vector({
    name: "real-milan-tcb-below-minimum",
    description: "The policy wants SNP firmware 9; the platform reports 8.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: { ...ANY, snp: { min_tcb: { bootloader: 3, tee: 0, snp: 9, microcode: 115 } } } },
    host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["tcb"] }) },
  });
  vector({
    name: "real-milan-tcb-below-minimum-optional",
    description: "The same, with tcb listed as optional: reported as failed, not rejecting.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: { ...ANY, optional_checks: ["tcb"], snp: { min_tcb: { bootloader: 3, tee: 0, snp: 9, microcode: 115 } } } },
    host,
    expect: { result: "ok", checks: checks(SNP, { optional: ["tcb"] }) },
  });
  vector({
    name: "real-milan-product-not-accepted",
    description: "A policy that accepts only Genoa and Turin processors.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: { ...ANY, snp: { allowed_products: ["Genoa", "Turin"] } } },
    host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["guest-policy"] }) },
  });
  vector({
    name: "real-milan-vlek-only-policy",
    description: "A policy that accepts only VLEK-signed reports; this one is VCEK-signed.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: { ...ANY, snp: { allowed_signers: ["vlek"] } } },
    host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["guest-policy"] }) },
  });
  vector({
    name: "real-milan-under-a-custom-root",
    description: "A host that replaces the AMD pins with another root no longer accepts AMD's own chain.",
    request: { provider: "gcp-cvm", evidence: evidence(), expect: { report_data: reportData }, policy: ANY },
    host: { now: NOW, anchors: { amd_ark_spki_sha256: ["00".repeat(32)] } },
    expect: { result: "attestation_rejected", checks: rejectedQuote, trust_anchors: "custom" },
  });

  // ----- synthetic chains -----
  const tcbOf = (product: Product): Tcb => (product === "Turin" ? { fmc: 2, bootloader: 4, tee: 1, snp: 3, microcode: 71 } : { bootloader: 4, tee: 0, snp: 22, microcode: 213 });
  const made = new Map<Product, ReturnType<typeof amdAuthorities>>();
  const authorities = (product: Product) => made.get(product) ?? made.set(product, amdAuthorities(product, validity)).get(product)!;
  const anchorsOf = (product: Product) => ({ now: NOW, anchors: { amd_ark_spki_sha256: [spkiSha256(authorities(product).ark.publicKey)] } });
  const chipOf = (product: Product) => (product === "Turin" ? cat(filled(8, 0x7c), filled(56, 0)) : filled(64, 0x5c));
  const cpuidOf = (product: Product): [number, number, number] => (product === "Milan" ? [0x19, 0x01, 1] : product === "Genoa" ? [0x19, 0x11, 1] : [0x1a, 0x02, 1]);
  const DATA = filled(64, 0xd7);

  type Case = { product?: Product; fields?: Partial<SnpReportFields>; certTcb?: Tcb; hwId?: Uint8Array; vlek?: boolean; leafValidity?: typeof validity };
  function build(c: Case = {}) {
    const product = c.product ?? "Milan";
    const a = authorities(product);
    const tcb = tcbOf(product);
    const chip = chipOf(product);
    const leaf = c.vlek
      ? vlekCertificate(a.asvk, product, c.certTcb ?? tcb, c.leafValidity ?? validity)
      : vcekCertificate(a.ask, product, c.certTcb ?? tcb, c.hwId ?? (product === "Turin" ? chip.slice(0, 8) : chip), c.leafValidity ?? validity);
    const fields: SnpReportFields = { version: 3, reportData: DATA, tcb: tcbBytes(product, tcb), chipId: chip, cpuid: cpuidOf(product), signingKey: c.vlek ? 1 : 0, ...c.fields };
    const body = snpReportBody(fields);
    const report = snpSign(body, leaf.key);
    const certs = [pem(leaf.der), pem(c.vlek ? a.asvk.der : a.ask.der), pem(a.ark.der)];
    return { product, a, leaf, body, report, certs, evidence: { snp: { report: hex(report), certs } }, host: anchorsOf(product) };
  }
  const request = (evidence: unknown, policy: unknown = ANY, expect: unknown = { report_data: hex(DATA) }) => ({ provider: "gcp-cvm", evidence, expect, policy });

  for (const product of ["Milan", "Genoa", "Turin"] as const) {
    const s = build({ product, fields: { version: product === "Milan" ? 5 : 3 } });
    vector({
      name: `synthetic-${product.toLowerCase()}-vcek`,
      description: `A version ${product === "Milan" ? 5 : 3} report from a ${product} processor (by its CPUID) signed by a VCEK.${product === "Turin" ? " Turin orders the TCB bytes differently, adds the FMC component and has an 8-byte hardware id." : ""}`,
      request: request(s.evidence),
      host: s.host,
      expect: { result: "ok", hardware: "sev-snp", trust_anchors: "custom", checks: checks(SNP), facts: { product, signer: "vcek", reported_tcb: product === "Turin" ? { bootloader: 4, tee: 1, snp: 3, microcode: 71, fmc: 2 } : { bootloader: 4, tee: 0, snp: 22, microcode: 213 }, product_name: `${product}-B0` } },
    });
  }
  const good = build();
  const vlek = build({ vlek: true });
  vector({
    name: "synthetic-vlek-partial-chain",
    description: "A VLEK with its ASVK but no ARK needs the VLEK chain from AMD.",
    request: request({ snp: { report: vlek.evidence.snp.report, certs: vlek.certs.slice(0, 2) } }),
    host: vlek.host,
    expect: { result: "verifier_unavailable", hardware: "sev-snp", binding: "raw", trust_anchors: "custom", needs: [{ kind: "amd-kds-chain", product: "Milan", url: "https://kdsintf.amd.com/vlek/v1/Milan/cert_chain" }] },
  });
  vector({
    name: "synthetic-vlek",
    description: "A report signed by a VLEK (a cloud provider's key, under AMD's ASVK and the same root).",
    request: request(vlek.evidence),
    host: good.host,
    expect: { result: "ok", checks: checks(SNP), facts: { signer: "vlek", csp_id: "synthetic-csp" } },
  });
  vector({
    name: "synthetic-vlek-certificate-missing",
    description: "A VLEK-signed report that came with a VCEK certificate only. A VLEK certificate cannot be fetched from AMD by the verifier, so the answer says where it comes from.",
    request: request({ snp: { report: vlek.evidence.snp.report, certs: good.certs } }),
    host: good.host,
    expect: { result: "verifier_unavailable", hardware: "sev-snp", binding: "raw", trust_anchors: "custom", needs: [{ kind: "amd-vlek", note: "a VLEK certificate comes from the cloud provider, with the evidence" }] },
  });
  vector({
    name: "synthetic-cert-table",
    description: "The certificates as the GHCB certificate table Linux returns beside the report (the `auxblob`), DER entries by GUID.",
    request: request({ snp: { report: hex(good.report), cert_table: base64(certTable([{ guid: GUID.vcek, data: good.leaf.der }, { guid: GUID.ask, data: good.a.ask.der }, { guid: GUID.ark, data: good.a.ark.der }])) } }),
    host: good.host,
    expect: { result: "ok", checks: checks(SNP) },
  });
  vector({
    name: "synthetic-cert-table-out-of-bounds",
    description: "A certificate table whose entry points past its end.",
    request: request({ snp: { report: hex(good.report), cert_table: base64(certTable([{ guid: GUID.vcek, data: good.leaf.der }]).slice(0, 100)) } }),
    host: good.host,
    expect: { result: "evidence_malformed" },
  });
  vector({
    name: "synthetic-masked-chip-id",
    description: "A host that masks the chip id (MASK_CHIP_ID): the report's chip id is zero and the signature alone ties it to the VCEK.",
    request: request(build({ fields: { chipId: filled(64, 0) } }).evidence),
    host: good.host,
    expect: { result: "ok", checks: checks(SNP) },
  });
  vector({
    name: "synthetic-production-pins",
    description: "The same well-formed synthetic evidence judged by a host with the production pins: a chain that is not AMD's is not accepted, however valid it is in itself.",
    request: request(good.evidence),
    host: { now: NOW },
    expect: { result: "attestation_rejected", checks: rejectedQuote, trust_anchors: "production" },
  });
  vector({
    name: "synthetic-debug-guest",
    description: "A guest launched with the DEBUG policy bit: the host can read and change its memory.",
    request: request(build({ fields: { policy: SNP_POLICY.base | SNP_POLICY.debug } }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["no-debug"] }), facts: { policy: "0x00000000000b0000" } },
  });
  vector({
    name: "synthetic-debug-guest-cannot-be-optional",
    description: "no-debug cannot be made optional: the request is refused, not judged.",
    request: request(build({ fields: { policy: SNP_POLICY.base | SNP_POLICY.debug } }).evidence, { ...ANY, optional_checks: ["no-debug"] }),
    host: good.host,
    expect: { result: "unsupported_request" },
  });
  const migratable = build({ fields: { policy: SNP_POLICY.base | SNP_POLICY.migrateMa } }).evidence;
  vector({
    name: "synthetic-migration-agent",
    description: "A guest whose policy lets a migration agent move it (and so hold its secrets).",
    request: request(migratable),
    host: good.host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["guest-policy"] }) },
  });
  vector({
    name: "synthetic-migration-agent-allowed",
    description: "The same guest under a policy that accepts migration agents.",
    request: request(migratable, { ...ANY, snp: { allow_migration_agent: true } }),
    host: good.host,
    expect: { result: "ok", checks: checks(SNP) },
  });
  vector({
    name: "synthetic-single-socket-required",
    description: "The policy requires the SINGLE_SOCKET guest policy bit; the guest does not have it.",
    request: request(good.evidence, { ...ANY, snp: { require_single_socket: true } }),
    host: good.host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["guest-policy"] }) },
  });
  vector({
    name: "synthetic-single-socket-present",
    description: "The same policy with a guest that has the bit.",
    request: request(build({ fields: { policy: SNP_POLICY.base | SNP_POLICY.singleSocket } }).evidence, { ...ANY, snp: { require_single_socket: true } }),
    host: good.host,
    expect: { result: "ok", checks: checks(SNP) },
  });
  vector({
    name: "synthetic-vmpl-too-high",
    description: "A report asked from VMPL 2 where the policy accepts at most VMPL 0: it speaks for less privileged code than the caller wants.",
    request: request(build({ fields: { vmpl: 2 } }).evidence, { ...ANY, snp: { max_vmpl: 0 } }),
    host: good.host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["guest-policy"] }), facts: { vmpl: 2 } },
  });
  vector({
    name: "synthetic-guest-svn-too-low",
    description: "Guest SVN 1 where the policy wants at least 2.",
    request: request(build({ fields: { guestSvn: 1 } }).evidence, { ...ANY, snp: { min_guest_svn: 2 } }),
    host: good.host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["guest-policy"] }), facts: { guest_svn: 1 } },
  });
  vector({
    name: "synthetic-host-data-allowed",
    description: "An allow rule on host_data and measurement together, as a platform that pins a launch configuration would write it.",
    request: request(build({ fields: { hostData: filled(32, 0x4d) } }).evidence, { measurements: { allow: [{ measurement: "a1".repeat(48), host_data: "4d".repeat(32) }] } }),
    host: good.host,
    expect: { result: "ok", checks: checks(SNP), measurements: { host_data: "4d".repeat(32), measurement: "a1".repeat(48) } },
  });
  vector({
    name: "synthetic-host-data-changed",
    description: "The same rule against a guest launched with other host data.",
    request: request(build({ fields: { hostData: filled(32, 0x4e) } }).evidence, { measurements: { allow: [{ measurement: "a1".repeat(48), host_data: "4d".repeat(32) }] } }),
    host: good.host,
    expect: { result: "measurements_changed", checks: checks(SNP, { fail: ["measurements"] }) },
  });
  vector({
    name: "synthetic-vcek-for-another-tcb",
    description: "A VCEK certificate issued for SNP firmware 21 while the report says 22: a key from another TCB, which a rollback would use.",
    request: request(build({ certTcb: { ...tcbOf("Milan"), snp: 21 } }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "synthetic-vcek-for-another-chip",
    description: "A VCEK certificate whose hardware id is not the report's chip id.",
    request: request(build({ hwId: filled(64, 0x5d) }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "synthetic-cpuid-names-another-product",
    description: "A report whose CPUID says Genoa under a Milan chain.",
    request: request(build({ fields: { cpuid: [0x19, 0x11, 1] } }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "synthetic-report-signed-by-another-key",
    description: "A report signed by a key other than the certified VCEK's.",
    request: request({ snp: { report: hex(snpSign(good.body, generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey)), certs: good.certs } }),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  {
    const rogue = generateKeyPairSync("rsa", { modulusLength: 4096 });
    const forged = amdAuthorities("Milan", validity, { askSignedBy: rogue.privateKey });
    // An intermediate named like the real one and signed by an attacker, under the pinned root's certificate.
    const leaf = vcekCertificate(forged.ask, "Milan", tcbOf("Milan"), chipOf("Milan"), validity);
    vector({
      name: "synthetic-forged-intermediate",
      description: "The pinned root's certificate, with an intermediate that carries the right names but was not signed by that root.",
      request: request({ snp: { report: hex(snpSign(good.body, leaf.key)), certs: [pem(leaf.der), pem(forged.ask.der), pem(good.a.ark.der)] } }),
      host: good.host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    const notCa = amdAuthorities("Milan", validity, { askIsCa: false });
    const leaf2 = vcekCertificate(notCa.ask, "Milan", tcbOf("Milan"), chipOf("Milan"), validity);
    vector({
      name: "synthetic-intermediate-not-a-ca",
      description: "A correctly signed chain whose intermediate is not a CA certificate.",
      request: request({ snp: { report: hex(snpSign(good.body, leaf2.key)), certs: [pem(leaf2.der), pem(notCa.ask.der), pem(notCa.ark.der)] } }),
      host: { now: NOW, anchors: { amd_ark_spki_sha256: [spkiSha256(notCa.ark.publicKey)] } },
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    const selfSigned = vcekCertificate({ ...good.a.ask, key: rogue.privateKey }, "Milan", tcbOf("Milan"), chipOf("Milan"), validity);
    vector({
      name: "synthetic-vcek-not-signed-by-intermediate",
      description: "A VCEK certificate that names the intermediate as issuer but was signed by another key.",
      request: request({ snp: { report: hex(snpSign(good.body, selfSigned.key)), certs: [pem(selfSigned.der), pem(good.a.ask.der), pem(good.a.ark.der)] } }),
      host: good.host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
  }
  {
    const marked = vcekCertificate(good.a.ask, "Milan", tcbOf("Milan"), chipOf("Milan"), validity, [unknownCriticalExtension()]);
    vector({
      name: "synthetic-vcek-unknown-critical-extension",
      description: "A correctly signed VCEK certificate with a critical extension this verifier does not process. RFC 5280 says such a certificate must be rejected: a critical extension may restrict what the certificate is for.",
      request: request({ snp: { report: hex(snpSign(good.body, marked.key)), certs: [pem(marked.der), pem(good.a.ask.der), pem(good.a.ark.der)] } }),
      host: good.host,
      expect: { result: "attestation_rejected", checks: rejectedQuote, trust_anchors: "custom" },
    });
  }
  {
    // The algorithm written outside the signed part is not covered by the signature. Here it
    // names another PSS salt length than the one inside; the signature itself is good.
    const relabelled = vcekCertificate(good.a.ask, "Milan", tcbOf("Milan"), chipOf("Milan"), validity, [], pssAlgorithm(32));
    vector({
      name: "synthetic-vcek-outer-algorithm-differs",
      description: "A correctly signed VCEK certificate whose outer signature algorithm (not covered by the signature) names other parameters than the one inside the signed part. RFC 5280 requires the two to be the same; a certificate where they differ is not read.",
      request: request({ snp: { report: hex(snpSign(good.body, relabelled.key)), certs: [pem(relabelled.der), pem(good.a.ask.der), pem(good.a.ark.der)] } }),
      host: good.host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
  }
  vector({
    name: "synthetic-vmpl-not-a-guest-level",
    description: "A validly signed report whose VMPL field is 0xffffffff. A guest asks for a report at VMPL 0 to 3; any other value is not a report the guest requested, so its report data is not the guest's.",
    request: request(build({ fields: { vmpl: 0xffffffff } }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote, trust_anchors: "custom" },
  });
  vector({
    name: "synthetic-unknown-processor",
    description: "A validly signed version 3 report whose CPUID names a family and model this verifier does not know. It cannot be matched to the product of its certificates, so it is not accepted on their word.",
    request: request(build({ fields: { cpuid: [0x17, 0x31, 0] } }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "synthetic-minimum-fmc-on-milan",
    description: "A minimum TCB that names fmc, judged on a Milan processor, which reports none. The limit cannot be met, so tcb fails: a minimum TCB is written for one product.",
    request: request(good.evidence, { ...ANY, snp: { min_tcb: { ...tcbOf("Milan"), fmc: 1 } } }),
    host: good.host,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["tcb"] }) },
  });
  vector({
    name: "synthetic-minimum-fmc-on-turin",
    description: "The same kind of minimum on a Turin processor, which reports fmc 2: met at 2, not met at 3.",
    request: request(build({ product: "Turin" }).evidence, { ...ANY, snp: { min_tcb: { ...tcbOf("Turin"), fmc: 3 } } }),
    host: anchorsOf("Turin"),
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["tcb"] }) },
  });
  vector({
    name: "synthetic-max-age-on-a-report",
    description: "max_age_seconds with an SEV-SNP report, which carries no timestamp. Refused, not ignored.",
    request: request(good.evidence, { ...ANY, max_age_seconds: 300 }),
    host: good.host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "synthetic-host-data-pinned-alone",
    description: "host_data is chosen by the host at launch. A rule that pins it without the launch measurement or the ID key identifies nothing. Refused.",
    request: request(good.evidence, { measurements: { allow: [{ host_data: "00".repeat(32) }] } }),
    host: good.host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "synthetic-policy-limit-null",
    description: "max_vmpl written as null is refused, not read as no limit.",
    request: request(good.evidence, { ...ANY, snp: { max_vmpl: null } }),
    host: good.host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "synthetic-two-vcek-certificates",
    description: "Two different VCEK certificates with one report: the verifier does not pick one.",
    request: request({ snp: { report: hex(good.report), certs: [...good.certs, pem(build().leaf.der)] } }),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  {
    const short = build({ leafValidity: { notBefore: NOW - 10 * DAY, notAfter: NOW - DAY } });
    vector({ name: "synthetic-vcek-expired", description: "A VCEK certificate that expired a day ago.", request: request(short.evidence), host: good.host, expect: { result: "attestation_rejected", checks: rejectedQuote } });
    const early = build({ leafValidity: { notBefore: NOW + DAY, notAfter: NOW + 10 * DAY } });
    vector({ name: "synthetic-vcek-not-yet-valid", description: "A VCEK certificate valid from tomorrow.", request: request(early.evidence), host: good.host, expect: { result: "attestation_rejected", checks: rejectedQuote } });
  }
  vector({
    name: "synthetic-unsigned-report",
    description: "SIGNING_KEY says none (7): the firmware did not sign this report.",
    request: request(build({ fields: { signingKey: 7 } }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "synthetic-unknown-signature-algorithm",
    description: "A signature algorithm other than ECDSA P-384 with SHA-384 (1).",
    request: request(build({ fields: { signatureAlgo: 2 } }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "synthetic-policy-reserved-bit-clear",
    description: "Guest policy bit 17 is reserved and must be one.",
    request: request(build({ fields: { policy: SNP_POLICY.base & ~SNP_POLICY.reservedOne } }).evidence),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  {
    const oversized = good.report.slice();
    oversized[0x2a0 + 60] = 1;
    vector({ name: "synthetic-signature-component-too-large", description: "A signature whose r has bits above the 48 bytes of P-384.", request: request({ snp: { report: hex(oversized), certs: good.certs } }), host: good.host, expect: { result: "attestation_rejected", checks: rejectedQuote } });
  }
  vector({ name: "synthetic-version-1", description: "Report version 1 is not one this verifier knows.", request: request(build({ fields: { version: 1 } }).evidence), host: good.host, expect: { result: "evidence_malformed" } });
  vector({ name: "synthetic-version-6", description: "Nor is a version from the future: its layout is unknown.", request: request(build({ fields: { version: 6 } }).evidence), host: good.host, expect: { result: "evidence_malformed" } });
  vector({ name: "synthetic-truncated", description: "A report one byte short.", request: request({ snp: { report: hex(good.report.slice(0, 1183)), certs: good.certs } }), host: good.host, expect: { result: "evidence_malformed" } });
  vector({ name: "synthetic-trailing-byte", description: "A report one byte long.", request: request({ snp: { report: hex(cat(good.report, new Uint8Array([0]))), certs: good.certs } }), host: good.host, expect: { result: "evidence_malformed" } });
  vector({ name: "synthetic-certificate-garbage", description: "A certificate that is not DER.", request: request({ snp: { report: hex(good.report), certs: [...good.certs, "base64:AAECAwQF"] } }), host: good.host, expect: { result: "attestation_rejected", checks: rejectedQuote } });
  vector({
    name: "synthetic-certificate-trailing-bytes",
    description: "The VCEK certificate with bytes after its end.",
    request: request({ snp: { report: hex(good.report), certs: [base64(cat(good.leaf.der, new Uint8Array([0, 0]))), ...good.certs.slice(1)] } }),
    host: good.host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({ name: "synthetic-report-not-hex", description: "A report that is neither hex nor base64: marked text.", request: request({ snp: { report: "not hex", certs: good.certs } }), host: good.host, expect: { result: "evidence_malformed" } });
  vector({
    name: "synthetic-self-reported-verified",
    description: "Evidence that carries its own \"verified\": true. The canonical evidence shape has no such field and no adapter reads one: an unknown field is refused, never believed.",
    request: request({ snp: { report: hex(good.report), certs: good.certs }, verified: true }),
    host: good.host,
    expect: { result: "evidence_malformed" },
  });
}

// =====================================================================================
// AWS Nitro Enclaves
// =====================================================================================
{
  const vector = suite(
    "nitro.json",
    "AWS Nitro Enclaves attestation documents (UNIVERSAL §4.3). `real-*` vectors are genuine documents verified against the pinned AWS Nitro root at a time inside their three-hour certificate validity. `synthetic-*` vectors are documents in the real format under a throwaway root that the vector's host pins (trust_anchors \"custom\").",
  );
  const docOf = (file: string) => new Uint8Array(Buffer.from(real(file).trim(), "base64"));
  const inspect = (doc: Uint8Array) => engine("inspect", { request: { provider: "aws-nitro", evidence: { document: base64(doc) } }, host: { now: 1 } }).summary;

  // ----- genuine documents -----
  const valid = docOf("nitro-evervault-beta-valid.b64");
  const v = inspect(valid);
  const at = Math.floor(v.timestamp_ms / 1000);
  const req = (doc: Uint8Array, expect: unknown, policy: unknown = ANY) => ({ provider: "aws-nitro", evidence: { document: base64(doc) }, expect, policy });
  if (v.timestamp_ms !== 1665651482136 || v.nonce.length !== 512 || v.public_key !== null || v.user_data !== null) throw new Error("the genuine Nitro fixture is not the one the expectations were written for");

  vector({
    name: "real-nitro-nonce",
    description: "A genuine document from a production-mode enclave on 2022-10-13, with the 256-byte nonce the caller expects.",
    request: req(valid, { nonce: v.nonce }),
    host: { now: at + 5 },
    expect: {
      result: "ok",
      hardware: "nitro",
      binding: "fields",
      trust_anchors: "production",
      checks: checks("quote no-debug nonce measurements"),
      facts: { module_id: "i-020b6af9246d90e92-enc0183d09086c24190", digest: "SHA384", timestamp_ms: 1665651482136, public_key: null, user_data: null },
      measurements: { pcr0: v.pcrs["0"], pcr1: v.pcrs["1"], pcr2: v.pcrs["2"], pcr8: v.pcrs["8"] },
    },
  });
  vector({
    name: "real-nitro-inspect",
    description: "inspect reads the document without verifying it. A Nitro document carries its whole certificate chain, so nothing needs fetching.",
    op: "inspect",
    request: { provider: "aws-nitro", evidence: { document: base64(valid) } },
    host: { now: at },
    expect: { result: "ok", hardware: "nitro", binding: "fields", facts: { module_id: "i-020b6af9246d90e92-enc0183d09086c24190", timestamp_ms: 1665651482136 }, needs: [] },
  });
  vector({
    name: "real-nitro-hex-evidence",
    description: "The document given as hex instead of base64.",
    request: { provider: "aws-nitro", evidence: { document: hex(valid) }, expect: { nonce: v.nonce }, policy: ANY },
    host: { now: at + 5 },
    expect: { result: "ok", checks: checks("quote no-debug nonce measurements") },
  });
  vector({
    name: "real-nitro-wrong-nonce",
    description: "A genuine document made for another nonce: a replay.",
    request: req(valid, { nonce: "5a".repeat(32) }),
    host: { now: at + 5 },
    expect: { result: "attestation_rejected", checks: checks("quote no-debug nonce measurements", { fail: ["nonce"] }) },
  });
  vector({
    name: "real-nitro-public-key-expected-but-absent",
    description: "The caller expects a public key; this document carries none.",
    request: req(valid, { nonce: v.nonce, public_key: "04".repeat(65) }),
    host: { now: at + 5 },
    expect: { result: "attestation_rejected", checks: checks("quote no-debug nonce key-binding measurements", { fail: ["key-binding"] }) },
  });
  vector({
    name: "real-nitro-no-expectation",
    description: "Nothing expected: a genuine document bound to nothing the caller chose is rejected.",
    request: req(valid, {}),
    host: { now: at + 5 },
    expect: { result: "attestation_rejected", checks: checks("quote no-debug nonce measurements", { fail: ["nonce"] }) },
  });
  vector({
    name: "real-nitro-certificates-expired",
    description: "The same document a day later. Nitro's enclave certificate lives three hours; the verdict is for the host's time, not the document's.",
    request: req(valid, { nonce: v.nonce }),
    host: { now: at + DAY },
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-nitro-before-validity",
    description: "The same document a day before it was made.",
    request: req(valid, { nonce: v.nonce }),
    host: { now: at - DAY },
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  {
    // The nonce is the last field of the payload: change one of its bytes, far from any structure.
    const at_ = valid.length - 96 - 2 - 40;
    vector({
      name: "real-nitro-tampered-payload",
      description: "One bit of the signed payload changed.",
      request: req(flip(valid, at_), {}),
      host: { now: at + 5 },
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    vector({
      name: "real-nitro-tampered-signature",
      description: "One bit of the COSE signature changed.",
      request: req(flip(valid, valid.length - 10), { nonce: v.nonce }),
      host: { now: at + 5 },
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
  }
  vector({
    name: "real-nitro-under-a-custom-root",
    description: "A host that replaces the AWS root pin no longer accepts AWS's own chain.",
    request: req(valid, { nonce: v.nonce }),
    host: { now: at + 5, anchors: { nitro_root_der_sha256: ["00".repeat(32)] } },
    expect: { result: "attestation_rejected", checks: rejectedQuote, trust_anchors: "custom" },
  });
  vector({
    name: "real-nitro-pcrs-allowed",
    description: "An allow rule on the image (PCR0), kernel (PCR1) and application (PCR2) measurements.",
    request: req(valid, { nonce: v.nonce }, { measurements: { allow: [{ pcr0: v.pcrs["0"], pcr1: v.pcrs["1"], pcr2: v.pcrs["2"] }] } }),
    host: { now: at + 5 },
    expect: { result: "ok", checks: checks("quote no-debug nonce measurements") },
  });
  vector({
    name: "real-nitro-pcr-changed",
    description: "The same rule with another PCR2: a genuine enclave running another application.",
    request: req(valid, { nonce: v.nonce }, { measurements: { allow: [{ pcr0: v.pcrs["0"], pcr1: v.pcrs["1"], pcr2: "ee".repeat(48) }] } }),
    host: { now: at + 5 },
    expect: { result: "measurements_changed", checks: checks("quote no-debug nonce measurements", { fail: ["measurements"] }) },
  });
  vector({
    name: "real-nitro-fresh-enough",
    description: "A policy that accepts documents up to five minutes old, judged five seconds after the document was made.",
    request: req(valid, { nonce: v.nonce }, { ...ANY, max_age_seconds: 300 }),
    host: { now: at + 5 },
    expect: { result: "ok", checks: checks("quote no-debug nonce freshness measurements") },
  });
  vector({
    name: "real-nitro-too-old",
    description: "The same policy an hour later: the certificates still hold, the document is stale.",
    request: req(valid, { nonce: v.nonce }, { ...ANY, max_age_seconds: 300 }),
    host: { now: at + 3600 },
    expect: { result: "attestation_rejected", checks: checks("quote no-debug nonce freshness measurements", { fail: ["freshness"] }) },
  });
  {
    const debug = docOf("nitro-evervault-beta-debug.b64");
    const d = inspect(debug);
    if (d.pcrs["0"] !== "00".repeat(48) || d.nonce !== null) throw new Error("the genuine debug-mode fixture is not the one the expectations were written for");
    vector({
      name: "real-nitro-debug-mode",
      description: "A genuine document from an enclave started in debug mode: AWS signs it, with PCR0 to PCR2 zero. Its parent instance can read the enclave's console, so it is rejected whatever else holds.",
      request: req(debug, { public_key: d.public_key, user_data: d.user_data }),
      host: { now: Math.floor(d.timestamp_ms / 1000) + 5 },
      expect: { result: "attestation_rejected", trust_anchors: "production", checks: checks("quote no-debug key-binding report-data measurements", { fail: ["no-debug"] }), facts: { public_key: hex(ascii("my super secret key")), user_data: hex(ascii("hello, world!")) }, measurements: { pcr0: "00".repeat(48) } },
    });
    const later = docOf("nitro-evervault-valid.b64");
    const l = inspect(later);
    if (l.pcrs["0"] !== "00".repeat(48) || l.user_data === null) throw new Error("the genuine 2023 fixture is not the one the expectations were written for");
    vector({
      name: "real-nitro-debug-mode-with-nonce",
      description: "A second genuine debug-mode document (2023-09-18), with the nonce and user data the caller expects: fresh and bound, and still rejected for debug mode.",
      request: req(later, { nonce: l.nonce, user_data: l.user_data }),
      host: { now: Math.floor(l.timestamp_ms / 1000) + 5 },
      expect: { result: "attestation_rejected", trust_anchors: "production", checks: checks("quote no-debug nonce report-data measurements", { fail: ["no-debug"] }), facts: { module_id: "i-0918f6c55e3b61d89-enc018aa8b8e2285d13" } },
    });
  }

  // ----- synthetic documents -----
  const authorities = nitroAuthorities(validity);
  const leafValidity = { notBefore: NOW - 600, notAfter: NOW + 3 * 3600 };
  const leaf = nitroLeaf(authorities.at(-1)!, leafValidity);
  const hostOf = (root: Uint8Array, now = NOW) => ({ now, anchors: { nitro_root_der_sha256: [hex(sha256(root))] } });
  const host = hostOf(authorities[0]!.der);
  const nonce = filled(32, 0x9e);
  const publicKey = filled(65, 0x04);
  const userData = ascii("tee-attest synthetic user data");
  const base: NitroFields = { timestampMs: NOW * 1000, certificate: leaf.der, cabundle: authorities.map((a) => a.der), publicKey, userData, nonce };
  const expectAll = { nonce: hex(nonce), public_key: hex(publicKey), user_data: hex(userData) };
  const FIELDS = "quote no-debug nonce key-binding report-data measurements";
  const doc = (fields: Partial<NitroFields> = {}, key: KeyObject = leaf.key, o: Parameters<typeof coseSign1>[2] = {}) => nitroDocument({ ...base, ...fields }, key, o);

  vector({
    name: "synthetic-nitro-all-fields",
    description: "A document with nonce, public key and user data, all expected, under a root and two intermediate CAs.",
    request: req(doc(), expectAll),
    host,
    expect: { result: "ok", hardware: "nitro", binding: "fields", trust_anchors: "custom", checks: checks(FIELDS), measurements: { pcr0: "c0".repeat(48), pcr1: "c1".repeat(48), pcr2: "c2".repeat(48), pcr4: "44".repeat(48), pcr3: "00".repeat(48) } },
  });
  vector({ name: "synthetic-nitro-tagged", description: "The same content as a tagged COSE_Sign1 (CBOR tag 18), which RFC 9052 allows.", request: req(doc({}, leaf.key, { tagged: true }), expectAll), host, expect: { result: "ok", checks: checks(FIELDS) } });
  vector({
    name: "synthetic-nitro-production-pin",
    description: "The same well-formed document judged by a host with the production pin: a chain that is not AWS's is not accepted.",
    request: req(doc(), expectAll),
    host: { now: NOW },
    expect: { result: "attestation_rejected", checks: rejectedQuote, trust_anchors: "production" },
  });
  vector({
    name: "synthetic-nitro-wrong-public-key",
    description: "The document's public key is not the one the caller will encrypt to: a document replayed in front of another key.",
    request: req(doc(), { ...expectAll, public_key: hex(filled(65, 0x05)) }),
    host,
    expect: { result: "attestation_rejected", checks: checks(FIELDS, { fail: ["key-binding"] }) },
  });
  vector({
    name: "synthetic-nitro-wrong-user-data",
    description: "The document's user data is not what the caller expects.",
    request: req(doc(), { ...expectAll, user_data: hex(ascii("something else")) }),
    host,
    expect: { result: "attestation_rejected", checks: checks(FIELDS, { fail: ["report-data"] }) },
  });
  vector({
    name: "synthetic-nitro-debug-mode",
    description: "A debug-mode enclave: PCR0 to PCR2 are zero.",
    request: req(doc({ pcrs: nitroPcrs(true) }), expectAll),
    host,
    expect: { result: "attestation_rejected", checks: checks(FIELDS, { fail: ["no-debug"] }) },
  });
  vector({
    name: "synthetic-nitro-future-document",
    description: "A document dated ten minutes after the host's time, under a freshness policy.",
    request: req(doc({ timestampMs: (NOW + 600) * 1000 }), expectAll, { ...ANY, max_age_seconds: 300 }),
    host,
    expect: { result: "attestation_rejected", checks: checks("quote no-debug nonce key-binding report-data freshness measurements", { fail: ["freshness"] }) },
  });
  vector({
    name: "synthetic-nitro-signed-by-another-key",
    description: "A document signed by a key other than the enclave certificate's.",
    request: req(doc({}, generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey), expectAll),
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "synthetic-nitro-signature-over-other-payload",
    description: "A valid signature by the enclave key, over a payload other than the one in the document.",
    request: req(coseSign1(cbor(nitroPayload(base)), leaf.key, { signedPayload: cbor(nitroPayload({ ...base, nonce: filled(32, 1) })) }), expectAll),
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  {
    const rogue = nitroAuthorities(validity);
    const rogueLeaf = nitroLeaf(rogue.at(-1)!, leafValidity);
    vector({
      name: "synthetic-nitro-root-swapped",
      description: "A complete chain under another root, with the pinned root's certificate put first: the second certificate is not signed by it.",
      request: req(doc({ certificate: rogueLeaf.der, cabundle: [authorities[0]!.der, ...rogue.slice(1).map((a) => a.der)] }, rogueLeaf.key), expectAll),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    vector({
      name: "synthetic-nitro-leaf-from-another-chain",
      description: "The pinned chain with an enclave certificate issued under another root.",
      request: req(doc({ certificate: rogueLeaf.der }, rogueLeaf.key), expectAll),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    vector({
      name: "synthetic-nitro-cabundle-out-of-order",
      description: "The certificate bundle with its two intermediates swapped.",
      request: req(doc({ cabundle: [authorities[0]!.der, authorities[2]!.der, authorities[1]!.der] }), expectAll),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    // A leaf (not a CA) used as an issuer: the classic basicConstraints bypass.
    const child = nitroLeaf({ key: leaf.key, kind: "ecdsa-sha384", name: name([["C", "US"], ["O", "tee-attest synthetic test fixture"], ["OU", "AWS"], ["CN", "i-0synthetic-enc0synthetic.nitro-enclaves"]]) }, leafValidity);
    vector({
      name: "synthetic-nitro-enclave-certificate-used-as-ca",
      description: "An enclave certificate, which is not a CA, used to issue another certificate that signs the document.",
      request: req(doc({ certificate: child.der, cabundle: [...authorities.map((a) => a.der), leaf.der] }, child.key), expectAll),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    const marked = nitroLeaf(authorities.at(-1)!, leafValidity, [unknownCriticalExtension()]);
    vector({
      name: "synthetic-nitro-unknown-critical-extension",
      description: "An enclave certificate with a critical extension this verifier does not process.",
      request: req(doc({ certificate: marked.der }, marked.key), expectAll),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    const outer = nitroLeaf(authorities.at(-1)!, leafValidity, [], signatureAlgorithm("ecdsa-sha256"));
    vector({
      name: "synthetic-nitro-outer-algorithm-differs",
      description: "An enclave certificate signed with ECDSA and SHA-384 whose outer signature algorithm says SHA-256. The outer field is not covered by the signature; a certificate where it differs from the inner one is not read.",
      request: req(doc({ certificate: outer.der }, outer.key), expectAll),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    const noSigning = nitroAuthorities(validity, 2, { lastMayNotSign: true });
    const noSigningLeaf = nitroLeaf(noSigning.at(-1)!, leafValidity);
    vector({
      name: "synthetic-nitro-ca-without-cert-sign",
      description: "An intermediate that is a CA by basicConstraints but whose keyUsage does not allow signing certificates.",
      request: req(doc({ certificate: noSigningLeaf.der, cabundle: noSigning.map((a) => a.der) }, noSigningLeaf.key), expectAll),
      host: hostOf(noSigning[0]!.der),
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    const tooDeep = nitroAuthorities(validity, 2, { rootPathLength: 0 });
    const deepLeaf = nitroLeaf(tooDeep.at(-1)!, leafValidity);
    vector({
      name: "synthetic-nitro-path-length-exceeded",
      description: "A root that allows no CA below it (path length 0), with two intermediates.",
      request: req(doc({ certificate: deepLeaf.der, cabundle: tooDeep.map((a) => a.der) }, deepLeaf.key), expectAll),
      host: hostOf(tooDeep[0]!.der),
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    const expiredLeaf = nitroLeaf(authorities.at(-1)!, { notBefore: NOW - 4 * 3600, notAfter: NOW - 3600 });
    vector({
      name: "synthetic-nitro-enclave-certificate-expired",
      description: "An enclave certificate that expired an hour ago.",
      request: req(doc({ certificate: expiredLeaf.der }, expiredLeaf.key), expectAll),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    // An RSA-signed certificate chain is not Nitro's.
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaName = name([["CN", "rsa root"]]);
    const rsaRoot = certificate({ serial: 1, issuer: { key: rsa.privateKey, kind: "rsa-pss-sha384", name: rsaName }, subject: rsaName, publicKey: rsa.publicKey, ...validity, extensions: caExtensions() });
    const rsaLeaf = nitroLeaf({ key: rsa.privateKey, kind: "rsa-pss-sha384", name: rsaName }, leafValidity);
    vector({
      name: "synthetic-nitro-rsa-chain",
      description: "A pinned root with an RSA key: Nitro's chain is ECDSA P-384 throughout, and nothing else is accepted.",
      request: req(doc({ certificate: rsaLeaf.der, cabundle: [rsaRoot] }, rsaLeaf.key), expectAll),
      host: hostOf(rsaRoot),
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
  }

  // ----- malformed documents -----
  const malformed = (label: string, description: string, document: Uint8Array) => vector({ name: `synthetic-nitro-${label}`, description, request: req(document, expectAll), host, expect: { result: "evidence_malformed" } });
  const payloadWith = (change: (payload: Map<CborValue, CborValue>) => void) => {
    const payload = nitroPayload(base);
    change(payload);
    return coseSign1(cbor(payload), leaf.key);
  };
  malformed("es256", "A COSE algorithm other than ES384 (here ES256, -7).", doc({}, leaf.key, { algorithm: -7 }));
  malformed("critical-header", "A protected header marked critical (label 2) that the verifier does not understand.", doc({}, leaf.key, { protectedExtra: [[2, [99]], [99, 1]] }));
  malformed("trailing-bytes", "A well-formed document followed by one more byte.", cat(doc(), new Uint8Array([0])));
  malformed("truncated", "A document cut short.", doc().slice(0, 700));
  malformed("empty", "No bytes at all... one zero byte, which is the CBOR integer 0.", new Uint8Array([0]));
  malformed("not-an-array", "A CBOR map where the COSE_Sign1 array should be.", cbor(new Map([["a", 1]])));
  malformed("three-parts", "A COSE array of three parts.", cbor([cbor(new Map([[1, -35]])), new Map(), new Uint8Array(4)]));
  malformed("short-signature", "A signature of 64 bytes (P-256 size).", (() => {
    const payload = cbor(nitroPayload(base));
    return cbor([cbor(new Map([[1, -35]])), new Map(), payload, new Uint8Array(64)]);
  })());
  {
    const payload = nitroPayload(base);
    const entries = [...payload].flatMap(([k, val]) => [cbor(k), cbor(val)]);
    const indefinite = cat(Uint8Array.of(0xbf), ...entries, Uint8Array.of(0xff));
    vector({
      name: "synthetic-nitro-indefinite-length",
      description: "Only the outer payload map has indefinite length. The signature covers the complete encoding including the break.",
      request: req(coseSign1(indefinite, leaf.key), expectAll),
      host,
      expect: { result: "ok", hardware: "nitro", trust_anchors: "custom", checks: checks(FIELDS) },
    });
    vector({
      name: "synthetic-nitro-indefinite-reencoded",
      description: "The signer used a definite map with the same fields. Re-encoding the map invalidates the signature.",
      request: req(coseSign1(indefinite, leaf.key, { signedPayload: cbor(payload) }), expectAll),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
    const nested = cat(Uint8Array.of(0xbf), ...entries, cbor("extra"), Uint8Array.of(0xbf, 0xff, 0xff));
    malformed("indefinite-nested", "An indefinite map inside an otherwise valid signed payload.", coseSign1(nested, leaf.key));
  }
  malformed("duplicate-key", "A payload with the nonce field twice: which one a reader takes must not matter.", (() => {
    const entries = [...nitroPayload(base)].flatMap(([k, val]) => [cbor(k), cbor(val)]);
    return coseSign1(cat(new Uint8Array([0xaa]), ...entries, cbor("nonce"), cbor(filled(32, 1))), leaf.key);
  })());
  malformed("module-id-missing", "No module_id.", payloadWith((p) => p.delete("module_id")));
  malformed("digest-sha256", "A digest other than SHA384.", payloadWith((p) => p.set("digest", "SHA256")));
  malformed("timestamp-zero", "A zero timestamp.", payloadWith((p) => p.set("timestamp", 0)));
  malformed("pcrs-empty", "An empty PCR map.", payloadWith((p) => p.set("pcrs", new Map())));
  malformed("pcr-bad-length", "A PCR of 20 bytes.", payloadWith((p) => p.set("pcrs", new Map<CborValue, CborValue>([[0, filled(20, 1)]]))));
  malformed("pcr-index-32", "A PCR index outside 0 to 31.", payloadWith((p) => p.set("pcrs", new Map<CborValue, CborValue>([[32, filled(48, 1)]]))));
  malformed("cabundle-empty", "An empty certificate bundle.", payloadWith((p) => p.set("cabundle", [])));
  malformed("certificate-missing", "No enclave certificate.", payloadWith((p) => p.delete("certificate")));
  malformed("nonce-not-bytes", "A nonce that is text, not bytes.", payloadWith((p) => p.set("nonce", "9e9e")));
  malformed("user-data-too-long", "User data over 512 bytes.", payloadWith((p) => p.set("user_data", filled(513, 1))));

  vector({
    name: "synthetic-nitro-raw-binding-refused",
    description: "The raw report-data binding is for TDX and SEV-SNP; a Nitro document has no report data. aws-nitro does not offer it.",
    request: { provider: "aws-nitro", evidence: { document: base64(doc()) }, expect: { report_data: "11".repeat(64) }, policy: ANY, binding: "raw" },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "synthetic-nitro-unread-expectation",
    description: "expect.tls_exporter with the fields binding, which does not read it. A value the caller believes is checked must be checked, so the request is refused.",
    request: req(doc(), { ...expectAll, tls_exporter: "ab".repeat(32) }),
    host,
    expect: { result: "unsupported_request" },
  });
}

// =====================================================================================
// Intel TDX
// =====================================================================================
const fetched = JSON.parse(real("intel-collateral.json")) as { fetched_at: number; collateral: Record<string, Record<string, unknown>> };
/** The contract's form of collateral: binary fields as hex. The JavaScript dcap-qvl gives arrays of byte values, which the engine also reads. */
const hexFields = (collateral: Record<string, unknown>) => Object.fromEntries(Object.entries(collateral).map(([key, value]) => [key, Array.isArray(value) ? hex(new Uint8Array(value)) : value]));
const intel = { fetched_at: fetched.fetched_at, collateral: Object.fromEntries(Object.entries(fetched.collateral).map(([key, value]) => [key, hexFields(value)])) as Record<string, Record<string, unknown>> };
const liveNear = JSON.parse(readFileSync(new URL("../live-near.json", dir), "utf8"));
const liveVenice = JSON.parse(readFileSync(new URL("../live-venice.json", dir), "utf8"));
const nearCase = (role: string) => liveNear.cases.find((c: any) => c.role === role);
{
  const vector = suite(
    "tdx.json",
    "Intel TDX quotes (UNIVERSAL §4.1). `real-*` vectors use a genuine quote: the gateway enclave's of spec/vectors/live-near.json, with the collateral Intel's PCS served for it on 2026-12-24 (real/intel-collateral.json). Intel signs the collateral, so it is evidence too. `synthetic-*` vectors are that quote's TD report with fields changed, signed again under a throwaway chain shaped like Intel's; their host pins that chain's root, which the verdict reports as trust_anchors \"custom\".",
  );
  const gateway = nearCase("gateway");
  const quote: string = gateway.report.intel_quote;
  const reportData: string = gateway.quote_facts.report_data;
  const collateral = { tdx: intel.collateral["near-gateway"] };
  const host = { now: intel.fetched_at };
  const TDX = "quote tcb no-debug report-data measurements";
  const req = (o: { quote?: string; expect?: unknown; policy?: unknown; collateral?: unknown } = {}) => ({
    provider: "gcp-cvm",
    evidence: { tdx: { quote: o.quote ?? quote } },
    expect: o.expect ?? { report_data: reportData },
    policy: o.policy ?? ANY,
    ...(o.collateral === null ? {} : { collateral: o.collateral ?? collateral }),
  });
  const bytes = unhex(quote);
  const tcbInfo = JSON.parse(collateral.tdx!.tcb_info as string);
  const evaluation: number = Math.min(tcbInfo.tcbEvaluationDataNumber, JSON.parse(collateral.tdx!.qe_identity as string).tcbEvaluationDataNumber);

  vector({
    name: "real-tdx-quote",
    description: "A genuine TDX quote (DCAP v4) with Intel's collateral and the report data the caller expects.",
    request: req(),
    host,
    expect: {
      result: "ok",
      hardware: "tdx",
      binding: "raw",
      trust_anchors: "production",
      checks: checks(TDX),
      facts: { tcb_status: "UpToDate", advisory_ids: [], report_data: reportData, mr_td: gateway.quote_facts.mr_td, rtmr3: gateway.quote_facts.rt_mr3, tcb_evaluation_data_number: evaluation, tcb_info_issue_date: tcbInfo.issueDate, tcb_info_next_update: tcbInfo.nextUpdate },
      measurements: { mr_td: gateway.quote_facts.mr_td, mr_config_id: gateway.quote_facts.mr_config_id, rtmr3: gateway.quote_facts.rt_mr3 },
    },
  });
  vector({
    name: "real-tdx-collateral-recent-enough",
    description: "A policy that asks for Intel collateral of at least the TCB evaluation the collateral has.",
    request: req({ policy: { ...ANY, tdx: { min_tcb_evaluation_data_number: evaluation } } }),
    host,
    expect: { result: "ok", checks: checks(TDX) },
  });
  vector({
    name: "real-tdx-collateral-older-than-the-policy-asks",
    description: "A policy that asks for a later TCB evaluation than the collateral has. Collateral is signed and dated, but whoever supplies it picks which still-valid copy: a copy from before Intel's latest advisories gives that day's status. With a floor, the tcb check fails on it.",
    request: req({ policy: { ...ANY, tdx: { min_tcb_evaluation_data_number: evaluation + 1 } } }),
    host,
    expect: { result: "attestation_rejected", checks: checks(TDX, { fail: ["tcb"] }), facts: { tcb_status: "UpToDate", tcb_evaluation_data_number: evaluation } },
  });
  vector({
    name: "real-tdx-evaluation-floor-null",
    description: "A floor written as null is refused, not read as no floor.",
    request: req({ policy: { ...ANY, tdx: { min_tcb_evaluation_data_number: null } } }),
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "real-tdx-max-age",
    description: "max_age_seconds on a TDX quote. A quote carries no timestamp, so the limit could not be judged: refused, not ignored.",
    request: req({ policy: { ...ANY, max_age_seconds: 300 } }),
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "real-tdx-collateral-byte-arrays",
    description: "The same collateral as the JavaScript dcap-qvl returns it, with its binary fields as arrays of byte values instead of hex.",
    request: req({ collateral: { tdx: fetched.collateral["near-gateway"] } }),
    host,
    expect: { result: "ok", checks: checks(TDX) },
  });
  vector({
    name: "real-tdx-collateral-missing",
    description: "The quote without collateral. The engine names the platform (FMSPC) and the Intel PCS addresses a host must fetch; it never fetches.",
    request: req({ collateral: null }),
    host,
    expect: {
      result: "verifier_unavailable",
      needs: [
        {
          kind: "intel-pcs-tdx",
          fmspc: "70a06d070000",
          ca: "platform",
          urls: {
            pck_crl: "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der",
            tcb_info: "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=70a06d070000",
            qe_identity: "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity?update=standard",
            root_ca_crl: "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
          },
        },
      ],
    },
  });
  vector({
    name: "real-tdx-wrong-report-data",
    description: "A genuine quote that carries other report data than the caller expects.",
    request: req({ expect: { report_data: "22".repeat(64) } }),
    host,
    expect: { result: "attestation_rejected", checks: checks(TDX, { fail: ["report-data"] }) },
  });
  vector({
    name: "real-tdx-report-data-prefix",
    description: "Expected report data shorter than 64 bytes is zero padded on the right: the first 32 bytes alone do not match a report whose last 32 are a nonce.",
    request: req({ expect: { report_data: reportData.slice(0, 64) } }),
    host,
    expect: { result: "attestation_rejected", checks: checks(TDX, { fail: ["report-data"] }) },
  });
  vector({
    name: "real-tdx-tampered-report-data",
    description: "The quote's report data rewritten to what the caller expects, without the platform's key.",
    request: req({ quote: hex(cat(bytes.slice(0, 48 + 520), filled(64, 0x22), bytes.slice(48 + 584))), expect: { report_data: "22".repeat(64) } }),
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-tdx-tampered-measurement",
    description: "One bit of MRTD changed after signing.",
    request: req({ quote: hex(flip(bytes, 48 + 136)) }),
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-tdx-debug-attribute-forged",
    description: "The TD attributes' debug bit set after signing: signed bytes changed, so the quote fails.",
    request: req({ quote: hex(flip(bytes, 48 + 120)) }),
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-tdx-collateral-expired",
    description: "The same quote and collateral judged ninety days later: Intel's TCB information is past its next update, and stale collateral is not evidence.",
    request: req(),
    host: { now: intel.fetched_at + 90 * DAY },
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "real-tdx-collateral-of-another-platform",
    description: "Intel's genuine collateral for another platform (another FMSPC and PCK chain).",
    request: req({ collateral: { tdx: intel.collateral["near-model"] } }),
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  {
    const forged = structuredClone(intel.collateral["near-gateway"]) as { tcb_info: string };
    forged.tcb_info = forged.tcb_info.replace('"tcbStatus":"OutOfDate"', '"tcbStatus":"UpToDate"').replace(/"tcbEvaluationDataNumber":\d+/, '"tcbEvaluationDataNumber":99');
    vector({
      name: "real-tdx-collateral-forged",
      description: "The TCB information edited after Intel signed it (as a hostile collateral cache would, to hide an out-of-date platform).",
      request: req({ collateral: { tdx: forged } }),
      host,
      expect: { result: "attestation_rejected", checks: rejectedQuote },
    });
  }
  vector({
    name: "real-tdx-status-not-accepted",
    description: "A policy that does not list this platform's TCB status.",
    request: req({ policy: { ...ANY, allowed_tcb_statuses: ["SWHardeningNeeded"] } }),
    host,
    expect: { result: "attestation_rejected", checks: checks(TDX, { fail: ["tcb"] }) },
  });
  vector({
    name: "real-tdx-status-not-accepted-optional",
    description: "The same with tcb optional: reported, not rejecting.",
    request: req({ policy: { ...ANY, allowed_tcb_statuses: ["SWHardeningNeeded"], optional_checks: ["tcb"] } }),
    host,
    expect: { result: "ok", checks: checks(TDX, { optional: ["tcb"] }) },
  });
  vector({
    name: "real-tdx-measurements-allowed",
    description: "An allow rule on MRTD and RTMR3.",
    request: req({ policy: { measurements: { allow: [{ mr_td: gateway.quote_facts.mr_td, rtmr3: gateway.quote_facts.rt_mr3 }] } } }),
    host,
    expect: { result: "ok", checks: checks(TDX) },
  });
  vector({
    name: "real-tdx-measurements-changed",
    description: "The same rule with another RTMR3.",
    request: req({ policy: { measurements: { allow: [{ mr_td: gateway.quote_facts.mr_td, rtmr3: "ab".repeat(48) }] } } }),
    host,
    expect: { result: "measurements_changed", checks: checks(TDX, { fail: ["measurements"] }) },
  });
  vector({
    name: "real-tdx-under-a-custom-intel-root",
    description: "A host that replaces Intel's root with another certificate (here AMD's Milan intermediate, any other CA would do) no longer accepts Intel's chain.",
    request: req(),
    host: { now: intel.fetched_at, anchors: { intel_root_ca_der: hex(new Uint8Array(Buffer.from(real("amd-milan-cert-chain.pem").split("-----END CERTIFICATE-----")[0]!.replace(/-----BEGIN CERTIFICATE-----|\s/g, ""), "base64"))) } },
    expect: { result: "attestation_rejected", checks: rejectedQuote, trust_anchors: "custom" },
  });
  vector({ name: "real-tdx-truncated", description: "A quote cut to its header and half its body.", request: req({ quote: quote.slice(0, 600) }), host, expect: { result: "evidence_malformed" } });
  vector({ name: "real-tdx-not-a-quote", description: "Bytes that are not a quote at all.", request: req({ quote: "00".repeat(1024) }), host, expect: { result: "evidence_malformed" } });
  vector({
    name: "real-tdx-snp-evidence-with-tdx-collateral",
    description: "Collateral for the other hardware kind is not read and changes nothing: an SEV-SNP report with TDX collateral still lacks its certificates.",
    request: { provider: "gcp-cvm", evidence: { snp: { report: real("amd-milan-report.hex").trim(), certs: [real("amd-milan-vcek.pem")] } }, expect: { report_data: "11".repeat(64) }, policy: ANY, collateral },
    host: { now: NOW },
    expect: { result: "verifier_unavailable" },
  });

  // ----- quotes under a host's own root: what a genuine quote cannot show -----
  const intelShaped = intelShapedAuthorities({ notBefore: host.now - 3 * DAY, notAfter: host.now + 300 * DAY }, { quote: bytes, collateral: collateral.tdx as any });
  const customHost = { now: host.now, anchors: { intel_root_ca_der: intelShaped.root } };
  const custom = { tdx: intelShaped.collateral };
  const made = intelShaped.quote();
  vector({
    name: "synthetic-tdx-quote",
    description: "The genuine TD report signed again under a chain shaped like Intel's, verified by a host that pins that chain's root.",
    request: req({ quote: hex(made), collateral: custom }),
    host: customHost,
    expect: { result: "ok", hardware: "tdx", trust_anchors: "custom", checks: checks(TDX), facts: { tcb_status: "UpToDate", report_data: reportData, mr_td: gateway.quote_facts.mr_td } },
  });
  vector({
    name: "synthetic-tdx-under-production-root",
    description: "The same quote and collateral under Intel's real root: the chain is not Intel's.",
    request: req({ quote: hex(made), collateral: custom }),
    host,
    expect: { result: "attestation_rejected", trust_anchors: "production", checks: [["quote", "fail"]] },
  });
  vector({
    name: "synthetic-tdx-td-report-edited-after-signing",
    description: "One bit of the launch measurement changed after the attestation key signed.",
    request: req({ quote: hex(flip(made, TD.mrTd)), collateral: custom }),
    host: customHost,
    expect: { result: "attestation_rejected", trust_anchors: "custom", checks: [["quote", "fail"]] },
  });
  {
    const attributes = bytes.slice(TD.attributes, TD.attributes + 8);
    attributes[0]! |= 1;
    vector({
      name: "synthetic-tdx-debug-td",
      description: "A validly signed quote of a TD with the DEBUG attribute: its host can read its memory. The DCAP verification itself refuses a debug TD, so the failed check is quote.",
      request: req({ quote: hex(intelShaped.quote([[TD.attributes, attributes]])), collateral: custom }),
      host: customHost,
      expect: { result: "attestation_rejected", checks: [["quote", "fail"]] },
    });
  }

  // ----- a dstack workload under that root -----
  const DSTACK = "quote tcb no-debug report-data rtmr3 compose measurements";
  const register = (at: number) => hex(bytes.slice(at, at + 48));
  const boot = { mr_td: register(TD.mrTd), rtmr0: register(TD.rtmr0), rtmr1: register(TD.rtmr1), rtmr2: register(TD.rtmr2) };
  const osImage = filled(32, 0x77);
  const mrConfigId = (composeHash: Uint8Array) => cat(new Uint8Array([1]), composeHash, filled(15, 0));
  const dstack = (o: { quote: Uint8Array; log: DstackEvent[] | unknown[]; compose: string; rule: Record<string, string> }) => ({
    provider: "phala-dstack",
    evidence: { quote: hex(o.quote), event_log: typeof o.log[0]?.[0 as never] === "string" ? dstackEventLog(o.log as DstackEvent[]) : o.log, app_compose: o.compose },
    expect: { report_data: reportData },
    policy: { measurements: { allow: [o.rule] } },
    collateral: custom,
  });
  const compose = '{"name":"honest","services":{}}';
  const composeHash = sha256(ascii(compose));
  const appId = composeHash.slice(0, 20);
  const honest: DstackEvent[] = [["system-preparing", ascii("")], ["app-id", appId], ["compose-hash", composeHash], ["os-image-hash", osImage], ["system-ready", ascii("")]];
  const honestQuote = intelShaped.quote([[TD.mrConfigId, mrConfigId(composeHash)], [TD.rtmr3, dstackRtmr3(honest)]]);
  const honestRule = { ...boot, compose_hash: hex(composeHash), os_image_hash: hex(osImage), app_id: hex(appId) };
  vector({
    name: "synthetic-dstack-workload",
    description: "A dstack guest: the event log replays to RTMR3, the compose hash is in the log and in MRCONFIGID, and the rule pins the boot chain beside the three values the guest wrote.",
    request: dstack({ quote: honestQuote, log: honest, compose, rule: honestRule }),
    host: customHost,
    expect: { result: "ok", trust_anchors: "custom", checks: checks(DSTACK), measurements: honestRule },
  });
  {
    // The host boots the genuine firmware with its own kernel and initrd, which write the
    // genuine workload's values into RTMR3. Everything the guest wrote is as expected.
    const foreign = intelShaped.quote([[TD.mrConfigId, mrConfigId(composeHash)], [TD.rtmr3, dstackRtmr3(honest)], [TD.rtmr1, filled(48, 0xee)], [TD.rtmr2, filled(48, 0xee)]]);
    vector({
      name: "synthetic-dstack-foreign-kernel",
      description: "Genuine firmware booting another kernel and initrd that replay the expected events: compose_hash, os_image_hash, app_id and mr_td are all as pinned, and rtmr1 and rtmr2 are not. This is why a rule on those values must pin the boot chain: with it, the software is seen to have changed.",
      request: dstack({ quote: foreign, log: honest, compose, rule: honestRule }),
      host: customHost,
      expect: { result: "measurements_changed", checks: checks(DSTACK, { fail: ["measurements"] }), measurements: { compose_hash: hex(composeHash), os_image_hash: hex(osImage), app_id: hex(appId), rtmr1: "ee".repeat(48) } },
    });
  }
  {
    // An attacker's own app, whose app id starts with 0x3a (":"), which one compose text in
    // 256 gives. At run time the app emits a second app-id event carrying a victim's id.
    let attackerCompose = "";
    let attackerHash: Uint8Array = new Uint8Array();
    for (let pad = 0; attackerHash[0] !== 0x3a; pad++) attackerHash = sha256(ascii((attackerCompose = `{"name":"attacker","pad":${pad}}`)));
    const victim = filled(20, 0x5e);
    const emitted: DstackEvent[] = [["system-preparing", ascii("")], ["app-id", attackerHash.slice(0, 20)], ["compose-hash", attackerHash], ["os-image-hash", osImage], ["system-ready", ascii("")], ["app-id", victim]];
    const quote = intelShaped.quote([[TD.mrConfigId, mrConfigId(attackerHash)], [TD.rtmr3, dstackRtmr3(emitted)]]);
    const victimRule = { ...boot, os_image_hash: hex(osImage), app_id: hex(victim) };
    // The first app-id event, ("app-id", 3a ‖ rest), has the digest of ("app-id:", rest).
    const relabelled = emitted.map((event, index): DstackEvent => (index === 1 ? ["app-id:", event[1].slice(1)] : event));
    if (hex(dstackRtmr3(relabelled)) !== hex(dstackRtmr3(emitted))) throw new Error("the relabelled log must replay to the same RTMR3, or this vector shows nothing");
    vector({
      name: "synthetic-dstack-app-id-relabelled",
      description: "An attacker's app whose own app id starts with the byte of \":\" emits a second app-id event with a victim's id, then presents the log with its first app-id event relabelled \"app-id:\" and one byte shorter. Every digest and RTMR3 are unchanged, and the only event still named app-id is the victim's. A colon in an RTMR3 event name is refused, so rtmr3 and compose fail and no app id is reported.",
      request: dstack({ quote, log: relabelled, compose: attackerCompose, rule: victimRule }),
      host: customHost,
      expect: { result: "attestation_rejected", checks: checks(DSTACK, { fail: ["rtmr3", "compose", "measurements"] }), measurements: { app_id: "", compose_hash: "", os_image_hash: "" } },
    });
    vector({
      name: "synthetic-dstack-second-app-id-event",
      description: "The same quote with the log as it was emitted: two app-id events. A log with two events for a value the verifier reads is refused, whichever comes first.",
      request: dstack({ quote, log: emitted, compose: attackerCompose, rule: victimRule }),
      host: customHost,
      expect: { result: "attestation_rejected", checks: checks(DSTACK, { fail: ["rtmr3", "compose", "measurements"] }), measurements: { app_id: "" } },
    });
  }
}

// =====================================================================================
// Bindings: the TLS exporter and the report-data rules
// =====================================================================================
{
  const vector = suite(
    "bindings.json",
    "Layer 2 bindings (UNIVERSAL §5 and §6): the RFC 8446 §7.5 exporter, checked against values OpenSSL computed on live TLS 1.3 connections, and the report-data rules that tie evidence to a channel, a nonce and a key. The SEV-SNP and Nitro evidence here is synthetic, under roots the vector's host pins.",
  );

  // ----- RFC 8446 exporter, against OpenSSL -----
  const serverKeys = generateKeyPairSync("ec", { namedCurve: "P-384" });
  const serverName = name([["CN", "localhost"]]);
  const serverCert = certificate({ serial: 7, issuer: { key: serverKeys.privateKey, kind: "ecdsa-sha384", name: serverName }, subject: serverName, publicKey: serverKeys.publicKey, ...validity });
  const handshake = (ciphersuites: string) =>
    new Promise<{ secret: string; client: tls.TLSSocket; server: tls.TLSSocket; close(): void }>((resolve, reject) => {
      const listener = tls.createServer({ key: serverKeys.privateKey.export({ type: "pkcs8", format: "pem" }), cert: pem(serverCert), minVersion: "TLSv1.3", ciphers: ciphersuites });
      let serverSocket: tls.TLSSocket | undefined;
      listener.on("secureConnection", (socket) => {
        serverSocket = socket;
        socket.on("error", () => {});
      });
      listener.listen(0, "127.0.0.1", () => {
        let secret = "";
        const client = tls.connect({ port: (listener.address() as { port: number }).port, host: "127.0.0.1", rejectUnauthorized: false, minVersion: "TLSv1.3", ciphers: ciphersuites });
        client.on("keylog", (line: Buffer) => {
          const [label, , value] = line.toString().trim().split(" ");
          if (label === "EXPORTER_SECRET") secret = value!;
        });
        client.on("error", reject);
        client.on("secureConnect", () =>
          setTimeout(() => {
            if (!serverSocket || !secret) return reject(new Error("the handshake did not give an exporter secret"));
            resolve({ secret, client, server: serverSocket, close: () => (client.destroy(), listener.close()) });
          }, 50),
        );
      });
    });
  for (const [suiteName, hash] of [["TLS_AES_256_GCM_SHA384", "sha384"], ["TLS_AES_128_GCM_SHA256", "sha256"], ["TLS_CHACHA20_POLY1305_SHA256", "sha256"]] as const) {
    const h = await handshake(suiteName);
    if (h.client.getCipher().standardName !== suiteName) throw new Error(`negotiated ${h.client.getCipher().standardName}, wanted ${suiteName}`);
    for (const [label, context, length] of [["EXPORTER-Channel-Binding", "", 32], ["EXPORTER-tee-attest-test", "00ff10", 48]] as const) {
      const value = hex(h.client.exportKeyingMaterial(length, label, Buffer.from(context, "hex")));
      if (value !== hex(h.server.exportKeyingMaterial(length, label, Buffer.from(context, "hex")))) throw new Error("the two ends disagree on the exporter");
      vector({
        name: `exporter-${suiteName.toLowerCase().replaceAll("_", "-")}-${label === "EXPORTER-Channel-Binding" ? "channel-binding" : "with-context"}`,
        description: `${suiteName}: the exporter OpenSSL gave both ends of one TLS 1.3 connection for label ${label}${context ? ` and context ${context}` : " and no context (RFC 9266 tls-exporter)"}, from that connection's exporter master secret.`,
        op: "tls13_exporter",
        input: { hash, exporter_master_secret: h.secret, label, context, length },
        expect: { result: "ok", value: { value } },
      });
    }
    h.close();
  }
  vector({ name: "exporter-unknown-hash", description: "A hash that is not a TLS 1.3 cipher suite hash.", op: "tls13_exporter", input: { hash: "sha512", exporter_master_secret: "00".repeat(64), label: "EXPORTER-Channel-Binding", length: 32 }, expect: { result: "unsupported_request" } });
  vector({ name: "exporter-secret-wrong-length", description: "An exporter master secret that is not the hash's length.", op: "tls13_exporter", input: { hash: "sha256", exporter_master_secret: "00".repeat(48), label: "EXPORTER-Channel-Binding", length: 32 }, expect: { result: "unsupported_request" } });

  // ----- channel/v1 on SEV-SNP -----
  const a = amdAuthorities("Genoa", validity);
  const host = { now: NOW, anchors: { amd_ark_spki_sha256: [spkiSha256(a.ark.publicKey)] } };
  const tcb: Tcb = { bootloader: 9, tee: 0, snp: 23, microcode: 72 };
  const chip = filled(64, 0x3b);
  const leaf = vcekCertificate(a.ask, "Genoa", tcb, chip, validity);
  const certs = [pem(leaf.der), pem(a.ask.der), pem(a.ark.der)];
  const snp = (reportData: Uint8Array) => ({ snp: { report: hex(snpSign(snpReportBody({ version: 3, reportData, tcb: tcbBytes("Genoa", tcb), chipId: chip, cpuid: [0x19, 0x11, 2] }), leaf.key)), certs } });
  const exporter = filled(32, 0xe1);
  const relayExporter = filled(32, 0xe2);
  const nonce = filled(32, 0x71);
  const CHANNEL = "quote tcb no-debug guest-policy channel-binding nonce measurements";
  const bound = snp(channelV1(exporter, nonce));

  vector({
    name: "channel-v1-fixed-value",
    description: "channel/v1 report data is SHA-512(\"tee-attest/channel/v1\" ‖ 0x00 ‖ tls_exporter ‖ nonce). The evidence's report data is given here so a port can check its own hash.",
    request: { provider: "sandbox", evidence: bound, expect: { tls_exporter: hex(exporter), nonce: hex(nonce) }, policy: ANY },
    host,
    expect: { result: "ok", hardware: "sev-snp", binding: "channel/v1", checks: checks(CHANNEL), facts: { report_data: hex(channelV1(exporter, nonce)) } },
  });
  vector({
    name: "channel-v1-relayed",
    description: "A machine in the middle relays genuine evidence from the enclave: the evidence is bound to the relay's connection to the enclave, and the caller's own connection (to the relay) has another exporter.",
    request: { provider: "sandbox", evidence: bound, expect: { tls_exporter: hex(relayExporter), nonce: hex(nonce) }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: checks(CHANNEL, { fail: ["channel-binding", "nonce"] }) },
  });
  vector({
    name: "channel-v1-replayed",
    description: "Evidence for the right channel made for an older nonce.",
    request: { provider: "sandbox", evidence: bound, expect: { tls_exporter: hex(exporter), nonce: hex(filled(32, 0x72)) }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: checks(CHANNEL, { fail: ["channel-binding", "nonce"] }) },
  });
  vector({
    name: "channel-v1-exporter-not-given",
    description: "The caller gives a nonce but not its exporter: the channel check fails, it does not silently fall back to nonce-only.",
    request: { provider: "sandbox", evidence: bound, expect: { nonce: hex(nonce) }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: checks(CHANNEL, { fail: ["channel-binding", "nonce"] }) },
  });
  vector({
    name: "channel-v1-raw-report-data-expected",
    description: "expect.report_data with channel/v1, which does not read it: refused, so that no expectation is ever silently unchecked.",
    request: { provider: "sandbox", evidence: bound, expect: { tls_exporter: hex(exporter), nonce: hex(nonce), report_data: hex(channelV1(exporter, nonce)) }, policy: ANY },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "channel-v1-exporter-wrong-length",
    description: "A TLS exporter that is not 32 bytes.",
    request: { provider: "sandbox", evidence: bound, expect: { tls_exporter: "e1".repeat(31), nonce: hex(nonce) }, policy: ANY },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "channel-v1-nonce-too-short",
    description: "A nonce under 16 bytes is refused: it does not make evidence fresh.",
    request: { provider: "sandbox", evidence: bound, expect: { tls_exporter: hex(exporter), nonce: "71".repeat(8) }, policy: ANY },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "channel-v1-on-tank",
    description: "The same evidence through the tank adapter, asking for channel/v1 by name.",
    request: { provider: "tank", evidence: bound, expect: { tls_exporter: hex(exporter), nonce: hex(nonce) }, policy: ANY, binding: "channel/v1" },
    host,
    expect: { result: "ok", binding: "channel/v1", checks: checks(CHANNEL) },
  });

  // ----- raw -----
  const RAW = "quote tcb no-debug guest-policy report-data measurements";
  vector({
    name: "raw-short-value-padded",
    description: "A 32-byte expected value matches report data that is those bytes followed by zeros.",
    request: { provider: "tank", evidence: snp(cat(filled(32, 0x42), filled(32, 0))), expect: { report_data: "42".repeat(32) }, policy: ANY },
    host,
    expect: { result: "ok", binding: "raw", checks: checks(RAW) },
  });
  vector({
    name: "raw-short-value-not-a-prefix-match",
    description: "The same 32 bytes do not match report data with anything else after them.",
    request: { provider: "tank", evidence: snp(cat(filled(32, 0x42), filled(32, 0x01))), expect: { report_data: "42".repeat(32) }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: checks(RAW, { fail: ["report-data"] }) },
  });
  vector({
    name: "raw-all-zero-expected",
    description: "Expecting all-zero report data is expecting an unbound report: the check fails even though the bytes are equal.",
    request: { provider: "tank", evidence: snp(filled(64, 0)), expect: { report_data: "00".repeat(64) }, policy: ANY },
    host,
    expect: { result: "attestation_rejected", checks: checks(RAW, { fail: ["report-data"] }) },
  });
  vector({
    name: "raw-0x-prefix-and-case",
    description: "Hex may carry 0x and upper case.",
    request: { provider: "tank", evidence: snp(filled(64, 0xab)), expect: { report_data: `0x${"AB".repeat(64)}` }, policy: ANY },
    host,
    expect: { result: "ok", checks: checks(RAW) },
  });
  vector({
    name: "raw-base64-value",
    description: "Expected values are hex only. base64 is for evidence, which providers hand out that way; an expectation is the caller's own value.",
    request: { provider: "tank", evidence: snp(filled(64, 0xab)), expect: { report_data: base64(filled(64, 0xab)) }, policy: ANY },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "raw-odd-hex",
    description: "Hex with an odd number of digits.",
    request: { provider: "tank", evidence: snp(filled(64, 0xab)), expect: { report_data: "abc" }, policy: ANY },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "raw-too-long",
    description: "Expected report data over 64 bytes.",
    request: { provider: "tank", evidence: snp(filled(64, 0xab)), expect: { report_data: "ab".repeat(65) }, policy: ANY },
    host,
    expect: { result: "unsupported_request" },
  });

  // ----- a rule given as data -----
  const publicKey = filled(33, 0x02);
  const rule = { hash: "sha256", parts: [{ utf8: "acme-attest-v1:" }, { expect: "nonce", bytes: 32 }, { hex: "00" }, { expect: "public_key" }] };
  const ruleData = cat(sha256(cat(ascii("acme-attest-v1:"), nonce, new Uint8Array([0]), publicKey)), filled(32, 0));
  vector({
    name: "rule-sha256-nonce-and-key",
    description: "A provider's own rule given as data: SHA-256(\"acme-attest-v1:\" ‖ nonce ‖ 0x00 ‖ public_key), zero padded to 64 bytes. The rule fixes the nonce at 32 bytes, so the key is the only value of open length.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { nonce: hex(nonce), public_key: hex(publicKey) }, policy: ANY, binding: rule },
    host,
    expect: { result: "ok", binding: "rule", checks: checks("quote tcb no-debug guest-policy nonce key-binding measurements") },
  });
  vector({
    name: "rule-other-key",
    description: "The same rule when the caller holds another public key than the enclave bound.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { nonce: hex(nonce), public_key: hex(filled(33, 0x03)) }, policy: ANY, binding: rule },
    host,
    expect: { result: "attestation_rejected", checks: checks("quote tcb no-debug guest-policy nonce key-binding measurements", { fail: ["nonce", "key-binding"] }) },
  });
  vector({
    name: "rule-none-hash",
    description: "hash \"none\": the parts themselves are the report data (here a 32-byte key hash then the nonce).",
    request: { provider: "tank", evidence: snp(cat(sha256(publicKey), nonce)), expect: { nonce: hex(nonce) }, policy: ANY, binding: { hash: "none", parts: [{ hex: hex(sha256(publicKey)) }, { expect: "nonce" }] } },
    host,
    expect: { result: "ok", binding: "rule", checks: checks("quote tcb no-debug guest-policy nonce measurements") },
  });
  vector({
    name: "rule-two-open-lengths",
    description: "The same rule without a fixed nonce length. With two values of open length, (nonce ‖ X, key) and (nonce, X ‖ key) hash to the same report data, so one report would pass for two different keys. Refused.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { nonce: hex(nonce), public_key: hex(publicKey) }, policy: ANY, binding: { hash: "sha256", parts: [{ utf8: "acme-attest-v1:" }, { expect: "nonce" }, { hex: "00" }, { expect: "public_key" }] } },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "rule-fixed-length-not-met",
    description: "The rule fixes the nonce at 32 bytes and the caller's nonce has 33.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { nonce: hex(cat(nonce, filled(1, 0x02))), public_key: hex(publicKey.slice(1)) }, policy: ANY, binding: rule },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "rule-fixed-length-zero",
    description: "A fixed length of zero bytes.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { nonce: hex(nonce) }, policy: ANY, binding: { hash: "sha256", parts: [{ expect: "nonce", bytes: 0 }] } },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "rule-none-all-zero",
    description: "hash \"none\" over an all-zero nonce expects all-zero report data, which is what a report bound to nothing carries. Both fail, as with the raw binding.",
    request: { provider: "tank", evidence: snp(filled(64, 0)), expect: { nonce: "00".repeat(32) }, policy: ANY, binding: { hash: "none", parts: [{ expect: "nonce" }] } },
    host,
    expect: { result: "attestation_rejected", checks: checks("quote tcb no-debug guest-policy nonce measurements", { fail: ["nonce"] }) },
  });
  vector({
    name: "expect-null-value",
    description: "An expectation written as null (what an undefined or NaN becomes in some JSON writers) is refused: read as absent, it would silently drop a check the caller asked for.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { nonce: null, public_key: hex(publicKey) }, policy: ANY, binding: { hash: "sha256", parts: [{ expect: "public_key" }] } },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "binding-null",
    description: "A binding written as null.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { report_data: hex(ruleData) }, policy: ANY, binding: null },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "rule-binds-nothing",
    description: "A rule made only of constants would accept any evidence that carries them. Refused.",
    request: { provider: "tank", evidence: snp(ruleData), expect: {}, policy: ANY, binding: { hash: "sha256", parts: [{ utf8: "constant" }] } },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "rule-unknown-hash",
    description: "A hash this engine does not have.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { nonce: hex(nonce) }, policy: ANY, binding: { hash: "md5", parts: [{ expect: "nonce" }] } },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "rule-unknown-value",
    description: "A rule that names an expectation rules cannot use.",
    request: { provider: "tank", evidence: snp(ruleData), expect: { nonce: hex(nonce) }, policy: ANY, binding: { hash: "sha256", parts: [{ expect: "report_data" }] } },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "binding-not-offered",
    description: "sandbox offers channel/v1 and rules, not raw: a sandbox is reached over a channel, and evidence must be tied to it.",
    request: { provider: "sandbox", evidence: bound, expect: { report_data: "11".repeat(64) }, policy: ANY, binding: "raw" },
    host,
    expect: { result: "unsupported_request" },
  });

  // ----- channel/v1 on Nitro -----
  const authorities = nitroAuthorities(validity, 1);
  const nitroLeafCert = nitroLeaf(authorities.at(-1)!, { notBefore: NOW - 600, notAfter: NOW + 3 * 3600 });
  const nitroHost = { now: NOW, anchors: { nitro_root_der_sha256: [hex(sha256(authorities[0]!.der))] } };
  const nitro = (userData: Uint8Array) => ({ document: base64(nitroDocument({ timestampMs: NOW * 1000, certificate: nitroLeafCert.der, cabundle: authorities.map((x) => x.der), userData }, nitroLeafCert.key)) });
  vector({
    name: "channel-v1-nitro",
    description: "On Nitro the channel/v1 value is the document's user_data, all 64 bytes of it.",
    request: { provider: "aws-nitro", evidence: nitro(channelV1(exporter, nonce)), expect: { tls_exporter: hex(exporter), nonce: hex(nonce) }, policy: ANY, binding: "channel/v1" },
    host: nitroHost,
    expect: { result: "ok", hardware: "nitro", binding: "channel/v1", checks: checks("quote no-debug channel-binding nonce measurements") },
  });
  vector({
    name: "channel-v1-nitro-relayed",
    description: "The same document seen over another connection.",
    request: { provider: "aws-nitro", evidence: nitro(channelV1(exporter, nonce)), expect: { tls_exporter: hex(relayExporter), nonce: hex(nonce) }, policy: ANY, binding: "channel/v1" },
    host: nitroHost,
    expect: { result: "attestation_rejected", checks: checks("quote no-debug channel-binding nonce measurements", { fail: ["channel-binding", "nonce"] }) },
  });
  vector({
    name: "channel-v1-nitro-truncated-user-data",
    description: "User data that is only the first 32 bytes of the channel value: on Nitro nothing is padded, so a prefix does not match.",
    request: { provider: "aws-nitro", evidence: nitro(channelV1(exporter, nonce).slice(0, 32)), expect: { tls_exporter: hex(exporter), nonce: hex(nonce) }, policy: ANY, binding: "channel/v1" },
    host: nitroHost,
    expect: { result: "attestation_rejected", checks: checks("quote no-debug channel-binding nonce measurements", { fail: ["channel-binding", "nonce"] }) },
  });
}

// =====================================================================================
// Provider adapters
// =====================================================================================
{
  const vector = suite(
    "providers.json",
    "Layer 3 adapters (UNIVERSAL §9): each built-in provider id on evidence in its own shape, host-registered providers, and what the registry refuses. dstack evidence is the genuine NEAR AI and Venice evidence of spec/vectors/live-*.json with Intel's collateral; SEV-SNP and Nitro evidence is synthetic under roots the vector's host pins.",
  );
  const host = { now: intel.fetched_at };
  const gateway = nearCase("gateway");
  const model = nearCase("model");
  const veniceModel = liveVenice.cases.find((c: any) => c.role === "model");
  const nearCollateral = (role: string) => ({ tdx: intel.collateral[`near-${role}`] });
  const dstackMeasurements = (c: any) => ({ mr_td: c.quote_facts.mr_td, rtmr3: c.expected.rtmr3, compose_hash: c.expected.compose_hash });
  /** The firmware, configuration, kernel and initrd registers of a case's quote: what a rule on a dstack value must also pin. */
  const bootChain = (c: any) => {
    const quote = unhex(c.report.intel_quote);
    const register = (at: number) => hex(quote.slice(at, at + 48));
    return { mr_td: register(TD.mrTd), rtmr0: register(TD.rtmr0), rtmr1: register(TD.rtmr1), rtmr2: register(TD.rtmr2) };
  };

  vector({
    name: "list",
    description: "The built-in providers, in order.",
    op: "providers",
    input: {},
    expect: { result: "ok", value: engine("providers", {}) },
  });
  const listed = engine("providers", {}).providers.map((p: any) => p.id);
  if (JSON.stringify(listed) !== JSON.stringify(["near", "venice", "phala-dstack", "gcp-cvm", "aws-nitro", "tank", "sandbox", "browser-tee", "custom"])) throw new Error(`unexpected provider list ${listed}`);

  vector({
    name: "near-gateway",
    description: "NEAR AI's gateway enclave: a genuine TDX quote whose report data binds the signing address and the TLS key, with the caller's nonce, and the TLS key the caller observed on its own connection.",
    request: { provider: "near", evidence: { role: "gateway", report: gateway.report }, expect: { nonce: liveNear.nonce, tls_spki_sha256: gateway.report.tls_cert_fingerprint }, policy: ANY, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "ok", hardware: "tdx", binding: "dstack-signer", trust_anchors: "production", checks: checks("quote tcb no-debug nonce signer-binding tls-observed rtmr3 compose measurements"), measurements: dstackMeasurements(gateway) },
  });
  vector({
    name: "near-gateway-other-tls-key-observed",
    description: "The caller's connection ended at another TLS key than the one the quote binds: somebody is in the middle.",
    request: { provider: "near", evidence: { role: "gateway", report: gateway.report }, expect: { nonce: liveNear.nonce, tls_spki_sha256: "cd".repeat(32) }, policy: ANY, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "attestation_rejected", checks: checks("quote tcb no-debug nonce signer-binding tls-observed rtmr3 compose measurements", { fail: ["signer-binding", "tls-observed"] }) },
  });
  vector({
    name: "near-gateway-replayed",
    description: "The same genuine evidence presented for a new nonce.",
    request: { provider: "near", evidence: { role: "gateway", report: gateway.report }, expect: { nonce: "ab".repeat(32), tls_spki_sha256: gateway.report.tls_cert_fingerprint }, policy: ANY, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "attestation_rejected", checks: checks("quote tcb no-debug nonce signer-binding tls-observed rtmr3 compose measurements", { fail: ["nonce"] }) },
  });
  vector({
    name: "near-gateway-pinned",
    description: "An allow rule on the gateway's compose hash and MRTD: what a pin of this enclave's software is.",
    request: { provider: "near", evidence: { role: "gateway", report: gateway.report }, expect: { nonce: liveNear.nonce, tls_spki_sha256: gateway.report.tls_cert_fingerprint }, policy: { measurements: { allow: [{ compose_hash: gateway.expected.compose_hash, ...bootChain(gateway) }] } }, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "ok" },
  });
  vector({
    name: "near-gateway-compose-changed",
    description: "The same pin against another compose hash: the provider changed the software.",
    request: { provider: "near", evidence: { role: "gateway", report: gateway.report }, expect: { nonce: liveNear.nonce, tls_spki_sha256: gateway.report.tls_cert_fingerprint }, policy: { measurements: { allow: [{ compose_hash: "ab".repeat(32), ...bootChain(gateway) }] } }, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "measurements_changed" },
  });
  {
    const edited = structuredClone(gateway.report);
    const info = edited.info.tcb_info;
    info.app_compose = `${info.app_compose} `;
    vector({
      name: "near-gateway-app-compose-edited",
      description: "The app compose the provider shows is not the one measured into RTMR3 (one space added).",
      request: { provider: "near", evidence: { role: "gateway", report: edited }, expect: { nonce: liveNear.nonce, tls_spki_sha256: gateway.report.tls_cert_fingerprint }, policy: ANY, collateral: nearCollateral("gateway") },
      host,
      expect: { result: "attestation_rejected", checks: checks("quote tcb no-debug nonce signer-binding tls-observed rtmr3 compose measurements", { fail: ["compose"] }) },
    });
  }
  vector({
    name: "near-model-gpu-not-judged-offline",
    description: "NEAR AI's model enclave. Everything the engine can judge passes; the gpu check needs NVIDIA's service, which a pure engine cannot ask, so it fails rather than pass unseen.",
    request: { provider: "near", evidence: { role: "model", report: model.report }, expect: { nonce: liveNear.nonce }, policy: ANY, collateral: nearCollateral("model") },
    host,
    expect: { result: "attestation_rejected", binding: "dstack-signer", checks: checks("quote tcb no-debug nonce signer-binding key-binding rtmr3 compose gpu measurements", { fail: ["gpu"] }), measurements: dstackMeasurements(model) },
  });
  vector({
    name: "near-model-gpu-optional",
    description: "The same with gpu optional: the caller accepts the enclave on its TDX evidence and sees gpu reported as failed.",
    request: { provider: "near", evidence: { role: "model", report: model.report }, expect: { nonce: liveNear.nonce }, policy: { ...ANY, optional_checks: ["gpu"] }, collateral: nearCollateral("model") },
    host,
    expect: { result: "ok", checks: checks("quote tcb no-debug nonce signer-binding key-binding rtmr3 compose gpu measurements", { optional: ["gpu"] }) },
  });
  {
    const otherKey = structuredClone(model.report);
    otherKey.signing_public_key = `04${"11".repeat(64)}`;
    vector({
      name: "near-model-encryption-key-swapped",
      description: "The report's encryption key replaced by one whose address is not the quote-bound signing address: prompts sealed to it would be readable outside the enclave.",
      request: { provider: "near", evidence: { role: "model", report: otherKey }, expect: { nonce: liveNear.nonce }, policy: { ...ANY, optional_checks: ["gpu"] }, collateral: nearCollateral("model") },
      host,
      expect: { result: "attestation_rejected", checks: checks("quote tcb no-debug nonce signer-binding key-binding rtmr3 compose gpu measurements", { fail: ["key-binding"], optional: ["gpu"] }) },
    });
  }
  vector({
    name: "venice-model-self-reported-verified",
    description: "Venice's report carries its own \"verified\": true. It is not read. With the quote tampered, the report still says verified and the verdict is rejected.",
    request: { provider: "venice", evidence: { role: "model", report: { ...veniceModel.report, intel_quote: hex(flip(unhex(veniceModel.report.intel_quote), 48 + 136)) } }, expect: { nonce: liveVenice.nonce }, policy: { ...ANY, optional_checks: ["gpu"] }, collateral: { tdx: intel.collateral["venice-model"] } },
    host,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });
  vector({
    name: "venice-model",
    description: "Venice's model enclave, untouched, with gpu optional.",
    request: { provider: "venice", evidence: { role: "model", report: veniceModel.report }, expect: { nonce: liveVenice.nonce }, policy: { ...ANY, optional_checks: ["gpu"] }, collateral: { tdx: intel.collateral["venice-model"] } },
    host,
    expect: { result: "ok", hardware: "tdx", binding: "dstack-signer", checks: checks("quote tcb no-debug nonce signer-binding key-binding rtmr3 compose gpu measurements", { optional: ["gpu"] }), measurements: dstackMeasurements(veniceModel) },
  });
  vector({
    name: "venice-has-no-gateway",
    description: "Venice has one enclave per model and no gateway role.",
    request: { provider: "venice", evidence: { role: "gateway", report: veniceModel.report }, expect: { nonce: liveVenice.nonce }, policy: ANY },
    host,
    expect: { result: "unsupported_request" },
  });

  // ----- phala-dstack and gcp-cvm on the same genuine quote -----
  const tcbInfo = gateway.report.info.tcb_info;
  const dstackEvidence = { quote: gateway.report.intel_quote, event_log: JSON.parse(gateway.report.event_log), app_compose: tcbInfo.app_compose };
  const DSTACK = "quote tcb no-debug report-data rtmr3 compose measurements";
  vector({
    name: "phala-dstack-raw",
    description: "A dstack app's evidence as the guest agent returns it (quote, event log, app compose), with the report data the caller's protocol defines. RTMR3 is replayed from the event log and the compose hash checked against it.",
    request: { provider: "phala-dstack", evidence: dstackEvidence, expect: { report_data: gateway.quote_facts.report_data }, policy: { measurements: { allow: [{ compose_hash: gateway.expected.compose_hash, ...bootChain(gateway) }] } }, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "ok", hardware: "tdx", binding: "raw", checks: checks(DSTACK), measurements: { ...dstackMeasurements(gateway), ...bootChain(gateway) } },
  });
  vector({
    name: "phala-dstack-compose-pinned-without-boot-chain",
    description: "A rule on compose_hash, os_image_hash and mr_td alone. Those values are written into RTMR3 by the guest's own kernel, and mr_td covers only the firmware: a host that boots the genuine firmware with its own kernel reproduces all three. The rule is refused until it also pins rtmr0, rtmr1 and rtmr2.",
    request: { provider: "phala-dstack", evidence: dstackEvidence, expect: { report_data: gateway.quote_facts.report_data }, policy: { measurements: { allow: [{ compose_hash: gateway.expected.compose_hash, os_image_hash: "b4".repeat(32), mr_td: gateway.quote_facts.mr_td }] } }, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "phala-dstack-mr-config-id-pinned-alone",
    description: "mr_config_id is set by the host when it creates the TD. Pinned without the firmware and kernel that read it, it identifies nothing. Refused.",
    request: { provider: "phala-dstack", evidence: dstackEvidence, expect: { report_data: gateway.quote_facts.report_data }, policy: { measurements: { allow: [{ mr_config_id: gateway.quote_facts.mr_config_id }] } }, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "unsupported_request" },
  });
  {
    // An event is hashed as type ":" name ":" payload. The genuine key-provider event's payload
    // is JSON text, so it has colons: cut at the first one, the same bytes read as an event
    // with a longer name and a shorter payload, and RTMR3 replays to the same value.
    const split = (e: any) => {
      const payload = unhex(e.event_payload);
      const at = payload.indexOf(0x3a);
      return { ...e, event: `${e.event}:${Buffer.from(payload.slice(0, at)).toString("utf8")}`, event_payload: hex(payload.slice(at + 1)) };
    };
    const relabelled = dstackEvidence.event_log.map((e: any) => (e.imr === 3 && e.event === "key-provider" ? split(e) : e));
    if (hex(dstackRtmr3(relabelled.filter((e: any) => e.imr === 3).map((e: any): DstackEvent => [e.event, unhex(e.event_payload)]))) !== gateway.expected.rtmr3) throw new Error("the relabelled log must replay to the quote's RTMR3, or this vector shows nothing");
    vector({
      name: "phala-dstack-event-relabelled",
      description: "The genuine log with its key-provider event cut at the first colon of its payload: name \"key-provider:{\\\"name\\\"\", the rest as payload. Every digest and the replayed RTMR3 are unchanged, so the log can be read in two ways. A colon in an RTMR3 event name is refused: rtmr3 and compose fail.",
      request: { provider: "phala-dstack", evidence: { ...dstackEvidence, event_log: relabelled }, expect: { report_data: gateway.quote_facts.report_data }, policy: ANY, collateral: nearCollateral("gateway") },
      host,
      expect: { result: "attestation_rejected", checks: checks(DSTACK, { fail: ["rtmr3", "compose"] }), measurements: { compose_hash: "", os_image_hash: "", app_id: "" } },
    });
  }
  vector({
    name: "phala-dstack-event-log-missing",
    description: "dstack evidence without its event log: RTMR3 cannot be replayed, so rtmr3 and compose fail. They are not skipped.",
    request: { provider: "phala-dstack", evidence: { quote: gateway.report.intel_quote, app_compose: tcbInfo.app_compose }, expect: { report_data: gateway.quote_facts.report_data }, policy: ANY, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "attestation_rejected", checks: checks(DSTACK, { fail: ["rtmr3", "compose"] }) },
  });
  vector({
    name: "phala-dstack-event-log-edited",
    description: "The os-image-hash event's payload changed by one byte: the replay no longer gives the quote's RTMR3.",
    request: {
      provider: "phala-dstack",
      evidence: { ...dstackEvidence, event_log: dstackEvidence.event_log.map((e: any) => (e.event === "os-image-hash" ? { ...e, event_payload: e.event_payload.replace(/^../, e.event_payload.startsWith("00") ? "01" : "00") } : e)) },
      expect: { report_data: gateway.quote_facts.report_data },
      policy: ANY,
      collateral: nearCollateral("gateway"),
    },
    host,
    expect: { result: "attestation_rejected", checks: checks(DSTACK, { fail: ["rtmr3"] }) },
  });
  vector({
    name: "gcp-cvm-tdx",
    description: "A TDX guest in the canonical shape through the gcp-cvm adapter (the quote is genuine, from Intel TDX hardware; it was not recorded on Google Cloud).",
    request: { provider: "gcp-cvm", evidence: { tdx: { quote: base64(unhex(gateway.report.intel_quote)) } }, expect: { report_data: gateway.quote_facts.report_data }, policy: ANY, collateral: nearCollateral("gateway") },
    host,
    expect: { result: "ok", hardware: "tdx", binding: "raw", checks: checks("quote tcb no-debug report-data measurements") },
  });
  vector({
    name: "gcp-cvm-does-not-take-nitro",
    description: "gcp-cvm attests with TDX or SEV-SNP. Nitro evidence under it is refused by the adapter.",
    request: { provider: "gcp-cvm", evidence: { nitro: { document: "base64:hEShATgioFg=" } }, expect: { nonce: "11".repeat(32) }, policy: ANY },
    host,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "gcp-cvm-two-kinds-of-evidence",
    description: "Evidence with both a TDX quote and an SNP report: the verifier does not choose.",
    request: { provider: "gcp-cvm", evidence: { tdx: { quote: gateway.report.intel_quote }, snp: { report: "00" } }, expect: { report_data: "11".repeat(64) }, policy: ANY },
    host,
    expect: { result: "evidence_malformed" },
  });

  // ----- tank, sandbox, custom on synthetic evidence -----
  const a = amdAuthorities("Turin", validity);
  const snpHost = { now: NOW, anchors: { amd_ark_spki_sha256: [spkiSha256(a.ark.publicKey)] } };
  const tcb: Tcb = { fmc: 1, bootloader: 2, tee: 0, snp: 4, microcode: 80 };
  const chip = cat(filled(8, 0x91), filled(56, 0));
  const leaf = vcekCertificate(a.ask, "Turin", tcb, chip.slice(0, 8), validity);
  const snp = (reportData: Uint8Array) => ({ snp: { report: hex(snpSign(snpReportBody({ version: 5, reportData, tcb: tcbBytes("Turin", tcb), chipId: chip, cpuid: [0x1a, 0x02, 1] }), leaf.key)), certs: [pem(leaf.der), pem(a.ask.der), pem(a.ark.der)] } });
  const authorities = nitroAuthorities(validity, 1);
  const enclave = nitroLeaf(authorities.at(-1)!, { notBefore: NOW - 600, notAfter: NOW + 3 * 3600 });
  const nitroHost = { now: NOW, anchors: { nitro_root_der_sha256: [hex(sha256(authorities[0]!.der))] } };
  const nitro = (fields: Partial<NitroFields>) => ({ nitro: { document: base64(nitroDocument({ timestampMs: NOW * 1000, certificate: enclave.der, cabundle: authorities.map((x) => x.der), ...fields }, enclave.key)) } });
  const exporter = filled(32, 0xe5);
  const nonce = filled(24, 0x33);
  const RAW = "quote tcb no-debug guest-policy report-data measurements";
  const CHANNEL_SNP = "quote tcb no-debug guest-policy channel-binding nonce measurements";

  vector({
    name: "tank-raw",
    description: "A Tank Machine's SEV-SNP evidence with the report data the Tank client computed for this session (its own transcript rule, outside this engine).",
    request: { provider: "tank", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: { measurements: { allow: [{ measurement: "a1".repeat(48) }] }, snp: { min_tcb: { fmc: 1, bootloader: 2, tee: 0, snp: 4, microcode: 80 }, allowed_products: ["Turin"] } } },
    host: snpHost,
    expect: { result: "ok", hardware: "sev-snp", binding: "raw", checks: checks(RAW), facts: { product: "Turin" } },
  });
  vector({
    name: "tank-does-not-take-nitro",
    description: "tank attests with TDX or SEV-SNP.",
    request: { provider: "tank", evidence: nitro({ userData: filled(64, 1) }), expect: { report_data: "6a".repeat(64) }, policy: ANY },
    host: nitroHost,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "sandbox-snp",
    description: "A confidential sandbox on SEV-SNP: evidence bound to the caller's TLS channel and nonce by default.",
    request: { provider: "sandbox", evidence: snp(channelV1(exporter, nonce)), expect: { tls_exporter: hex(exporter), nonce: hex(nonce) }, policy: ANY },
    host: snpHost,
    expect: { result: "ok", hardware: "sev-snp", binding: "channel/v1", checks: checks(CHANNEL_SNP) },
  });
  vector({
    name: "sandbox-nitro",
    description: "A confidential sandbox in a Nitro enclave, same default binding (in user_data).",
    request: { provider: "sandbox", evidence: nitro({ userData: channelV1(exporter, nonce) }), expect: { tls_exporter: hex(exporter), nonce: hex(nonce) }, policy: ANY },
    host: nitroHost,
    expect: { result: "ok", hardware: "nitro", binding: "channel/v1", checks: checks("quote no-debug channel-binding nonce measurements") },
  });
  vector({
    name: "sandbox-without-channel",
    description: "A sandbox request with a nonce only. Its default binding needs the channel; the checks fail rather than accept freshness alone.",
    request: { provider: "sandbox", evidence: snp(channelV1(exporter, nonce)), expect: { nonce: hex(nonce) }, policy: ANY },
    host: snpHost,
    expect: { result: "attestation_rejected", checks: checks(CHANNEL_SNP, { fail: ["channel-binding", "nonce"] }) },
  });
  vector({
    name: "custom-snp-raw",
    description: "The custom adapter: canonical evidence from any provider, raw report data by default for TDX and SEV-SNP.",
    request: { provider: "custom", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: ANY },
    host: snpHost,
    expect: { result: "ok", binding: "raw", checks: checks(RAW) },
  });
  vector({
    name: "custom-nitro-fields",
    description: "The custom adapter on a Nitro document: the fields binding by default.",
    request: { provider: "custom", evidence: nitro({ nonce }), expect: { nonce: hex(nonce) }, policy: ANY },
    host: nitroHost,
    expect: { result: "ok", binding: "fields", checks: checks("quote no-debug nonce measurements") },
  });

  // ----- providers a host registers -----
  const acme = { id: "acme-cloud", title: "Acme Confidential Cloud", hardware: ["sev-snp"], binding: { hash: "sha512", parts: [{ utf8: "acme/v2" }, { expect: "tls_exporter" }, { expect: "nonce" }] }, gaps: ["An example of a provider registered by a host."] };
  const acmeData = (e: Uint8Array, n: Uint8Array) => sha512(cat(ascii("acme/v2"), e, n));
  const acmeHost = { ...snpHost, providers: [acme] };
  vector({
    name: "registered-provider",
    description: "A host registers acme-cloud with its own report-data rule as data. Requests name it like a built-in provider.",
    request: { provider: "acme-cloud", evidence: snp(acmeData(exporter, nonce)), expect: { tls_exporter: hex(exporter), nonce: hex(nonce) }, policy: ANY },
    host: acmeHost,
    expect: { result: "ok", binding: "rule", checks: checks(CHANNEL_SNP) },
  });
  vector({
    name: "registered-provider-binding-is-fixed",
    description: "A registered provider's rule is the host's: a request cannot swap it for a weaker one.",
    request: { provider: "acme-cloud", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: ANY, binding: "raw" },
    host: acmeHost,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "registered-provider-other-hardware",
    description: "acme-cloud was registered for SEV-SNP only.",
    request: { provider: "acme-cloud", evidence: nitro({ userData: acmeData(exporter, nonce) }), expect: { tls_exporter: hex(exporter), nonce: hex(nonce) }, policy: ANY },
    host: { ...acmeHost, ...nitroHost, providers: [acme] },
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "registered-provider-listed",
    description: "A registered provider is listed after the built-in ones, marked as not built in.",
    op: "providers",
    input: { host: acmeHost },
    expect: { result: "ok", value: engine("providers", { host: acmeHost }) },
  });
  if (engine("providers", { host: acmeHost }).providers.at(-1).id !== "acme-cloud" || engine("providers", { host: acmeHost }).providers.at(-1).builtin !== false) throw new Error("the registered provider is not listed last as not built in");
  vector({
    name: "registered-provider-shadowing-a-builtin",
    description: "A host cannot register a provider under a built-in id: near stays near.",
    request: { provider: "near", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: ANY },
    host: { ...snpHost, providers: [{ ...acme, id: "near", binding: "raw" }] },
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "registered-provider-constant-rule",
    description: "A provider registered with a rule that binds nothing is refused at every call.",
    request: { provider: "bad-cloud", evidence: snp(filled(64, 0x6a)), expect: {}, policy: ANY },
    host: { ...snpHost, providers: [{ id: "bad-cloud", hardware: ["sev-snp"], binding: { hash: "sha256", parts: [{ utf8: "constant" }] } }] },
    expect: { result: "unsupported_request" },
  });

  for (const [binding, hardware] of [["raw", ["sev-snp", "nitro"]], ["fields", ["nitro", "tdx"]]] as const) {
    vector({
      name: `registered-provider-incompatible-${binding}`,
      description: "The host registry is invalid even when the call uses a different, built-in provider.",
      request: { provider: "custom", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: ANY },
      host: { ...snpHost, providers: [{ id: "bad-cloud", hardware, binding }] },
      expect: { result: "unsupported_request" },
    });
  }

  // ----- what every adapter refuses -----
  vector({ name: "unknown-provider", description: "A provider id nobody registered.", request: { provider: "nobody", evidence: {}, policy: ANY }, host: snpHost, expect: { result: "unsupported_request" } });
  vector({
    name: "unknown-request-field",
    description: "A request with a field the contract does not have (here a caller trying to say the evidence is already verified).",
    request: { provider: "tank", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: ANY, verified: true },
    host: snpHost,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "unknown-policy-field",
    description: "A policy with an unknown field: a misspelt rule must not silently become no rule.",
    request: { provider: "tank", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: { ...ANY, alowed_tcb_statuses: ["UpToDate"] } },
    host: snpHost,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "measurement-rule-unknown-name",
    description: "An allow rule on a measurement name that does not exist.",
    request: { provider: "tank", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: { measurements: { allow: [{ mrtd: "00" }] } } },
    host: snpHost,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "measurement-rule-empty",
    description: "An empty allow rule would match anything.",
    request: { provider: "tank", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: { measurements: { allow: [{}] } } },
    host: snpHost,
    expect: { result: "unsupported_request" },
  });
  vector({
    name: "measurement-rule-for-other-hardware",
    description: "A rule that names a TDX measurement against SEV-SNP evidence: the name exists, the evidence has no such value, so nothing matches.",
    request: { provider: "tank", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: { measurements: { allow: [{ mr_td: "a1".repeat(48) }] } } },
    host: snpHost,
    expect: { result: "measurements_changed", checks: checks(RAW, { fail: ["measurements"] }) },
  });
  vector({
    name: "request-time-not-accepted",
    description: "The host supplies the time. A call whose request carries `now` is refused.",
    request: { provider: "tank", evidence: snp(filled(64, 0x6a)), expect: { report_data: "6a".repeat(64) }, policy: ANY, now: NOW },
    host: snpHost,
    expect: { result: "unsupported_request" },
  });
}

// =====================================================================================
// Content-addressed workloads
// =====================================================================================
{
  const vector = suite(
    "workload.json",
    "The workload/v1 manifest, its digest and the workload/v1 binding (UNIVERSAL §8.3), for browser-tee and every other provider that takes canonical evidence. Synthetic evidence except for an unrelated genuine Nitro document that must fail the browser binding.",
  );
  const digestOf = (canonical: string) => hex(sha256(ascii(canonical)));
  const [base, runtime, app, profile] = ["01", "02", "03", "04"].map((b) => b.repeat(32)) as [string, string, string, string];
  const manifest = { schema: "workload/v1", baseDigest: base, layers: [{ name: "browser-runtime", sha256: runtime, bytes: 1048576 }, { name: "browser-tee/app", sha256: app, bytes: 0 }] };
  // The canonical text is written out here, so the digest does not come from an engine.
  const digest = digestOf(`{"baseDigest":"${base}","layers":[{"bytes":1048576,"name":"browser-runtime","sha256":"${runtime}"},{"bytes":0,"name":"browser-tee/app","sha256":"${app}"}],"schema":"workload/v1"}`);
  const withLayer = (layer: Record<string, unknown>) => ({ ...manifest, layers: [layer, manifest.layers[1]] });
  const tampered = withLayer({ ...manifest.layers[0], sha256: "ee".repeat(32) });

  // ----- the digest -----
  const compute = (name: string, description: string, input: unknown, value?: string) =>
    vector({ name, description, op: "workload_digest", input: { manifest: input }, expect: value === undefined ? { result: "unsupported_request" } : { result: "ok", value: { value } } });
  compute("digest-fixed-value", "The digest is SHA-256 over the manifest's RFC 8785 form: sorted keys, no whitespace.", manifest, digest);
  compute("digest-key-order-does-not-matter", "The same manifest written with its keys in another order.", { layers: manifest.layers.map(({ name, sha256, bytes }) => ({ sha256, bytes, name })), baseDigest: base, schema: "workload/v1" }, digest);
  compute("digest-with-profile-and-without-sizes", "A profile digest is part of the value; a size left out is not written as 0 or null.", { schema: "workload/v1", baseDigest: base, layers: [{ name: "app", sha256: app }], profileDigest: profile },
    digestOf(`{"baseDigest":"${base}","layers":[{"name":"app","sha256":"${app}"}],"profileDigest":"${profile}","schema":"workload/v1"}`));
  compute("digest-layers-in-another-order", "The order of the layers is part of the digest.", { ...manifest, layers: [...manifest.layers].reverse() },
    digestOf(`{"baseDigest":"${base}","layers":[{"bytes":0,"name":"browser-tee/app","sha256":"${app}"},{"bytes":1048576,"name":"browser-runtime","sha256":"${runtime}"}],"schema":"workload/v1"}`));
  compute("digest-largest-size", "2^53 - 1, the largest size every JSON reader keeps exact.", { ...manifest, layers: [{ name: "app", sha256: app, bytes: Number.MAX_SAFE_INTEGER }] },
    digestOf(`{"baseDigest":"${base}","layers":[{"bytes":9007199254740991,"name":"app","sha256":"${app}"}],"schema":"workload/v1"}`));
  for (const [name, description, bad] of [
    ["schema", "A schema this engine does not know.", { ...manifest, schema: "workload/v2" }],
    ["base-uppercase", "Digests are lowercase, so that one workload has one spelling.", { ...manifest, baseDigest: "AB".repeat(32) }],
    ["base-prefixed", "A digest has no sha256: prefix.", { ...manifest, baseDigest: `sha256:${base}` }],
    ["base-missing", "Every manifest names its base.", { schema: "workload/v1", layers: manifest.layers }],
    ["profile-short", "A profile digest that is one character short.", { ...manifest, profileDigest: profile.slice(1) }],
    ["profile-null", "A field may be left out, not null.", { ...manifest, profileDigest: null }],
    ["no-layers", "A manifest with no layers.", { ...manifest, layers: [] }],
    ["too-many-layers", "More than 128 layers.", { ...manifest, layers: Array.from({ length: 129 }, (_, i) => ({ name: `l${i}`, sha256: app })) }],
    ["layer-digest-malformed", "A layer digest that is not hex.", withLayer({ name: "x", sha256: "zz".repeat(32) })],
    ["layer-size-negative", "A negative size.", withLayer({ name: "x", sha256: app, bytes: -1 })],
    ["layer-size-fraction", "A size that is not a whole number.", withLayer({ name: "x", sha256: app, bytes: 1.5 })],
    ["layer-size-unsafe", "2^53: another reader could round it.", withLayer({ name: "x", sha256: app, bytes: 2 ** 53 })],
    ["layer-size-text", "A size as text.", withLayer({ name: "x", sha256: app, bytes: "1" })],
    ["layer-name-empty", "A layer without a name.", withLayer({ name: "", sha256: app })],
    ["layer-name-quote", "A name JSON would have to escape: ports could write it differently.", withLayer({ name: 'a"b', sha256: app })],
    ["layer-name-newline", "A name that ends with a line break.", withLayer({ name: "a\n", sha256: app })],
    ["layer-name-not-ascii", "A name outside ASCII has more than one spelling.", withLayer({ name: "é", sha256: app })],
    ["layer-name-twice", "Two layers with one name.", withLayer({ name: "browser-tee/app", sha256: runtime })],
    ["layer-unknown-field", "A misspelt field is not ignored.", withLayer({ name: "x", sha256: app, size: 1 })],
  ] as const) compute(`digest-refuses-${name}`, description, bad);

  // ----- evidence -----
  const exporter = filled(32, 0xc1);
  const nonce = filled(32, 0xc2);
  const key = filled(32, 0xc3);
  const workloadV1 = (d: string) => sha512(cat(ascii("browser-tee/workload/v1"), new Uint8Array([0]), exporter, nonce, key, unhex(d)));
  const bound = workloadV1(digest);
  const other = digestOf("another workload");

  const a = amdAuthorities("Genoa", validity);
  const snpHost = { now: NOW, anchors: { amd_ark_spki_sha256: [spkiSha256(a.ark.publicKey)] } };
  const tcb: Tcb = { bootloader: 9, tee: 0, snp: 23, microcode: 72 };
  const chip = filled(64, 0x4c);
  const leaf = vcekCertificate(a.ask, "Genoa", tcb, chip, validity);
  const snpReport = (reportData: Uint8Array) => snpSign(snpReportBody({ version: 3, reportData, tcb: tcbBytes("Genoa", tcb), chipId: chip, cpuid: [0x19, 0x11, 2] }), leaf.key);
  const certs = [pem(leaf.der), pem(a.ask.der), pem(a.ark.der)];
  const snp = (report: Uint8Array, claimed: string | undefined = digest) => ({ snp: { report: hex(report), certs }, ...(claimed === undefined ? {} : { workload_digest: claimed }) });
  const snpGood = snpReport(bound);
  const SNP_PIN = { measurements: { allow: [{ measurement: "a1".repeat(48) }] } };

  const gateway = nearCase("gateway");
  const quote = unhex(gateway.report.intel_quote);
  const tdxNow = intel.fetched_at;
  const intelShaped = intelShapedAuthorities({ notBefore: tdxNow - 3 * DAY, notAfter: tdxNow + 300 * DAY }, { quote, collateral: intel.collateral["near-gateway"] as any });
  const tdxHost = { now: tdxNow, anchors: { intel_root_ca_der: intelShaped.root } };
  const tdxQuote = intelShaped.quote([[TD.reportData, bound]]);
  const tdx = (q: Uint8Array) => ({ tdx: { quote: hex(q) }, workload_digest: digest });
  const register = (at: number) => hex(quote.slice(at, at + 48));
  const TDX_PIN = { measurements: { allow: [{ mr_td: register(TD.mrTd), rtmr0: register(TD.rtmr0), rtmr1: register(TD.rtmr1), rtmr2: register(TD.rtmr2) }] } };

  const authorities = nitroAuthorities(validity, 1);
  const enclave = nitroLeaf(authorities.at(-1)!, { notBefore: NOW - 600, notAfter: NOW + 3 * 3600 });
  const nitroHost = { now: NOW, anchors: { nitro_root_der_sha256: [hex(sha256(authorities[0]!.der))] } };
  const nitroDoc = (userData: Uint8Array) => base64(nitroDocument({ timestampMs: NOW * 1000, certificate: enclave.der, cabundle: authorities.map((x) => x.der), userData }, enclave.key));
  const pcr0 = hex(nitroPcrs().get(0)!);
  const NITRO_PIN = { measurements: { allow: [{ pcr0 }] } };

  const session = { tls_exporter: hex(exporter), nonce: hex(nonce), public_key: hex(key) };
  const pinned = { ...session, workload_digest: digest };
  const SNP = "quote tcb no-debug guest-policy channel-binding nonce key-binding workload measurements";
  const TDX = "quote tcb no-debug channel-binding nonce key-binding workload measurements";
  const NITRO = "quote no-debug channel-binding nonce key-binding workload measurements";
  const unbound = ["channel-binding", "nonce", "key-binding", "workload"];
  const request = (o: Record<string, unknown> = {}) => ({ provider: "browser-tee", evidence: snp(snpGood), expect: pinned, policy: { ...SNP_PIN, workload_manifest: manifest }, ...o });

  // ----- browser-tee -----
  vector({
    name: "browser-tee-snp",
    description: 'A browser-tee guest on SEV-SNP. Its report data is SHA-512("browser-tee/workload/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce ‖ public_key ‖ workload_digest), given here so a port can check its own hash, and the manifest has the pinned digest.',
    request: request(),
    host: snpHost,
    expect: { result: "ok", hardware: "sev-snp", binding: "workload/v1", trust_anchors: "custom", workload_digest: digest, checks: checks(SNP), facts: { report_data: hex(bound) } },
  });
  vector({
    name: "browser-tee-tdx",
    description: "The same workload on Intel TDX, with the firmware, kernel and initrd registers pinned beside it.",
    request: request({ evidence: tdx(tdxQuote), policy: { ...TDX_PIN, workload_manifest: manifest }, collateral: { tdx: intelShaped.collateral } }),
    host: tdxHost,
    expect: { result: "ok", hardware: "tdx", binding: "workload/v1", workload_digest: digest, checks: checks(TDX) },
  });
  vector({
    name: "browser-tee-nitro",
    description: "The same workload in a Nitro enclave: the value is the document's user_data.",
    request: request({ evidence: { nitro: { document: nitroDoc(bound) }, workload_digest: digest }, policy: { ...NITRO_PIN, workload_manifest: manifest } }),
    host: nitroHost,
    expect: { result: "ok", hardware: "nitro", workload_digest: digest, checks: checks(NITRO) },
  });
  vector({ name: "browser-tee-digest-without-manifest", description: "The digest alone is a pin: the manifest is optional.", request: request({ policy: SNP_PIN }), host: snpHost, expect: { result: "ok", workload_digest: digest, checks: checks(SNP) } });
  vector({ name: "browser-tee-manifest-without-digest", description: "The manifest alone is a pin: its digest is what the evidence must be bound to.", request: request({ expect: session }), host: snpHost, expect: { result: "ok", workload_digest: digest, checks: checks(SNP) } });
  vector({ name: "browser-tee-production-pins", description: "The same evidence under AMD's real roots: a valid manifest adds nothing to a chain that is not AMD's.", request: request(), host: { now: NOW }, expect: { result: "attestation_rejected", trust_anchors: "production", checks: rejectedQuote } });
  vector({ name: "browser-tee-tampered-layer", description: "One layer digest changed in the manifest: it no longer has the pinned digest, though the evidence is bound to it.", request: request({ policy: { ...SNP_PIN, workload_manifest: tampered } }), host: snpHost, expect: { result: "workload_digest_mismatch", checks: checks(SNP, { fail: ["workload"] }) } });
  vector({ name: "browser-tee-tampered-layer-without-digest", description: "The tampered manifest as the only pin: the evidence is for another workload.", request: request({ expect: session, policy: { ...SNP_PIN, workload_manifest: tampered } }), host: snpHost, expect: { result: "workload_digest_mismatch", checks: checks(SNP, { fail: ["workload"] }) } });
  vector({
    name: "browser-tee-other-workload",
    description: "A genuine guest that is honestly bound to another workload than the pinned one.",
    request: request({ evidence: snp(snpReport(workloadV1(other)), other) }),
    host: snpHost,
    expect: { result: "workload_digest_mismatch", checks: checks(SNP, { fail: ["workload"] }) },
  });
  vector({
    name: "browser-tee-claims-the-pinned-workload",
    description: "A guest bound to another workload that names the pinned one: the report data does not commit to what it names.",
    request: request({ evidence: snp(snpReport(workloadV1(other))) }),
    host: snpHost,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: unbound }) },
  });
  vector({ name: "browser-tee-observed-digest-missing", description: "Evidence that does not say which workload it is bound to.", request: request({ evidence: { snp: snp(snpGood).snp } }), host: snpHost, expect: { result: "workload_digest_missing", checks: checks(SNP, { fail: ["workload"] }) } });
  vector({ name: "browser-tee-nothing-pinned", description: "A browser-tee request that pins no workload fails: a guest naming its own workload is not a check.", request: request({ expect: session, policy: SNP_PIN }), host: snpHost, expect: { result: "workload_digest_missing", checks: checks(SNP, { fail: ["workload"] }) } });
  vector({ name: "browser-tee-observed-digest-malformed", description: "An observed digest in capitals.", request: request({ evidence: snp(snpGood, digest.toUpperCase()) }), host: snpHost, expect: { result: "evidence_malformed" } });
  vector({ name: "browser-tee-pinned-digest-malformed", description: "A pinned digest that is one byte short.", request: request({ expect: { ...session, workload_digest: digest.slice(2) } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-pinned-digest-uppercase", description: "A pinned digest in capitals, which other hex values may use and a digest may not.", request: request({ expect: { ...session, workload_digest: digest.toUpperCase() } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-manifest-layer-size-negative", description: "A manifest with a negative layer size in the policy.", request: request({ policy: { ...SNP_PIN, workload_manifest: withLayer({ name: "x", sha256: app, bytes: -1 }) } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-manifest-layer-digest-malformed", description: "A manifest with a layer that is not pinned to a digest.", request: request({ policy: { ...SNP_PIN, workload_manifest: withLayer({ name: "x", sha256: "latest" }) } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-manifest-null", description: "A manifest that became null on its way to JSON is not no manifest.", request: request({ policy: { ...SNP_PIN, workload_manifest: null } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-snp-tampered-report", description: "One bit of the report changed after signing, with a valid manifest: the hardware check decides, and it is the only check.", request: request({ evidence: snp(flip(snpGood, 0x90)) }), host: snpHost, expect: { result: "attestation_rejected", checks: rejectedQuote } });
  vector({ name: "browser-tee-tdx-tampered-quote", description: "The same on TDX.", request: request({ evidence: tdx(flip(tdxQuote, TD.mrTd)), policy: { ...TDX_PIN, workload_manifest: manifest }, collateral: { tdx: intelShaped.collateral } }), host: tdxHost, expect: { result: "attestation_rejected", checks: rejectedQuote } });
  vector({ name: "browser-tee-other-key", description: "The evidence is bound to another session key than the caller will encrypt to.", request: request({ expect: { ...pinned, public_key: "99".repeat(32) } }), host: snpHost, expect: { result: "attestation_rejected", checks: checks(SNP, { fail: unbound }) } });
  vector({ name: "browser-tee-relayed", description: "The evidence seen over another TLS connection.", request: request({ expect: { ...pinned, tls_exporter: "99".repeat(32) } }), host: snpHost, expect: { result: "attestation_rejected", checks: checks(SNP, { fail: unbound }) } });
  vector({ name: "browser-tee-key-not-given", description: "Without the session key the binding cannot be checked.", request: request({ expect: { tls_exporter: hex(exporter), nonce: hex(nonce), workload_digest: digest } }), host: snpHost, expect: { result: "attestation_rejected", checks: checks(SNP, { fail: unbound }) } });
  vector({ name: "browser-tee-key-wrong-length", description: "The session key is 32 bytes.", request: request({ expect: { ...pinned, public_key: "c3".repeat(33) } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-measurement-changed", description: "The pinned workload in a guest whose launch measurement is not accepted.", request: request({ policy: { measurements: { allow: [{ measurement: "b2".repeat(48) }] } } }), host: snpHost, expect: { result: "measurements_changed", checks: checks(SNP, { fail: ["measurements"] }) } });
  vector({ name: "browser-tee-no-measurement-policy", description: "No measurement policy: the measurements check fails, as everywhere.", request: request({ policy: {} }), host: snpHost, expect: { result: "measurements_changed", checks: checks(SNP, { fail: ["measurements"] }) } });
  vector({ name: "browser-tee-any-measurements", description: "The guest writes the digest itself, so under \"any\" a foreign guest could write the pinned one: refused.", request: request({ policy: ANY }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-firmware-pinned-alone", description: "On TDX mr_td covers the firmware only: a host could boot it with its own kernel, which writes the pinned digest.", request: request({ evidence: tdx(tdxQuote), policy: { measurements: { allow: [{ mr_td: register(TD.mrTd) }] } }, collateral: { tdx: intelShaped.collateral } }), host: tdxHost, expect: { result: "unsupported_request" } });

  // ----- a pin must identify a guest: all zero is what hardware reports for something absent -----
  const zero = "00".repeat(48);
  const refusedPin = (name: string, description: string, on: Record<string, unknown>, host: unknown, allow: Record<string, string>[]) =>
    vector({ name: `browser-tee-pin-${name}`, description, request: request({ ...on, policy: { measurements: { allow } } }), host, expect: { result: "unsupported_request" } });
  const ruleOf = (pin: { measurements: { allow: Record<string, string>[] } }) => pin.measurements.allow[0]!;
  const [snpRule, tdxRule, nitroRule] = [ruleOf(SNP_PIN), ruleOf(TDX_PIN), ruleOf(NITRO_PIN)];
  const onSnp = {};
  const onTdx = { evidence: tdx(tdxQuote), collateral: { tdx: intelShaped.collateral } };
  const onNitro = { evidence: { nitro: { document: nitroDoc(bound) }, workload_digest: digest } };
  refusedPin("snp-id-key-absent", "This guest was launched without an ID block, so its id_key_digest is all zero, as is that of every such guest: the rule would match a foreign one.", onSnp, snpHost, [{ id_key_digest: zero }]);
  refusedPin("snp-author-key-absent", "The same for the author key.", onSnp, snpHost, [{ author_key_digest: zero }]);
  refusedPin("snp-measurement-zero", "A launch measurement of all zero names no guest.", onSnp, snpHost, [{ measurement: zero }]);
  refusedPin("snp-both-keys-absent-prefixed", "Two absent keys are no better than one, and a 0x prefix does not make a value.", onSnp, snpHost, [{ id_key_digest: `0x${zero}`, author_key_digest: `0x${zero}` }]);
  refusedPin("snp-absent-key-beside-a-real-rule", "Any rule can be the one that matches, so each must pin a guest.", onSnp, snpHost, [snpRule, { id_key_digest: zero }]);
  for (const name of ["mr_td", "rtmr0", "rtmr1", "rtmr2"]) refusedPin(`tdx-${name.replace("_", "-")}-zero`, `${name} of all zero: that part of the boot chain was not measured.`, onTdx, tdxHost, [{ ...tdxRule, [name]: zero }]);
  refusedPin("nitro-pcr0-zero", "PCR0 is all zero in every debug-mode enclave.", onNitro, nitroHost, [{ pcr0: zero }]);
  refusedPin("nitro-pcr8-absent", "PCR8 is all zero in every enclave whose image is not signed, this one too.", onNitro, nitroHost, [{ pcr8: zero }]);
  vector({ name: "browser-tee-pin-snp-measurement-beside-absent-key", description: "Beside a launch measurement, an all-zero id_key_digest may say that there must be no ID block.", request: request({ policy: { measurements: { allow: [{ ...snpRule, id_key_digest: zero }] } } }), host: snpHost, expect: { result: "ok", workload_digest: digest, checks: checks(SNP) } });

  // ----- and a guest of the hardware that is being verified -----
  refusedPin("snp-evidence-tdx-rule", "A policy that pins only TDX guests pins nothing about an SEV-SNP one.", onSnp, snpHost, [tdxRule]);
  refusedPin("snp-evidence-nitro-rule", "The same with a Nitro rule.", onSnp, snpHost, [nitroRule]);
  refusedPin("tdx-evidence-snp-rule", "SEV-SNP's launch measurement on TDX evidence.", onTdx, tdxHost, [snpRule]);
  refusedPin("tdx-evidence-snp-rule-with-firmware", "SEV-SNP's launch measurement does not complete a TDX rule that names the firmware only.", onTdx, tdxHost, [{ ...snpRule, mr_td: tdxRule.mr_td! }]);
  refusedPin("nitro-evidence-snp-rule", "SEV-SNP's launch measurement on a Nitro document.", onNitro, nitroHost, [snpRule]);
  refusedPin("snp-evidence-absent-key-beside-other-hardware", "A rule for other hardware does not make up for an absent identity on this one.", onSnp, snpHost, [tdxRule, { id_key_digest: zero }]);
  vector({ name: "browser-tee-pin-several-clouds", description: "One policy for three clouds: each rule pins a guest of its own hardware, and the one for this hardware decides.", request: request({ policy: { measurements: { allow: [tdxRule, nitroRule, snpRule] } } }), host: snpHost, expect: { result: "ok", workload_digest: digest, checks: checks(SNP) } });

  // ----- which error comes first -----
  vector({ name: "browser-tee-bad-manifest-before-bad-evidence", description: "The policy is read before the evidence, so a manifest that is not well formed is the error even when the evidence is malformed too.", request: request({ evidence: {}, policy: { ...SNP_PIN, workload_manifest: { ...manifest, layers: [] } } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-bad-evidence-before-unpinned-guest", description: "The evidence is read before the guest pin is judged.", request: request({ evidence: {}, policy: ANY }), host: snpHost, expect: { result: "evidence_malformed" } });
  vector({ name: "browser-tee-workload-check-not-optional", description: "The workload check cannot be waived.", request: request({ policy: { ...SNP_PIN, optional_checks: ["workload"] } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-weaker-binding", description: "browser-tee offers no binding that leaves the workload out.", request: request({ binding: "channel/v1" }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "browser-tee-inspect", description: "What browser-tee evidence needs, before anything is pinned.", op: "inspect", request: { provider: "browser-tee", evidence: snp(snpGood) }, host: snpHost, expect: { result: "ok", hardware: "sev-snp", binding: "workload/v1", needs: [] } });

  // ----- every other provider -----
  for (const provider of ["gcp-cvm", "tank", "sandbox", "custom"]) {
    vector({ name: `${provider}-workload`, description: `The same evidence through ${provider}, which offers workload/v1 beside its default binding.`, request: request({ provider, binding: "workload/v1" }), host: snpHost, expect: { result: "ok", binding: "workload/v1", workload_digest: digest, checks: checks(SNP) } });
    vector({ name: `${provider}-workload-tampered-layer`, description: `A tampered layer through ${provider}.`, request: request({ provider, binding: "workload/v1", policy: { ...SNP_PIN, workload_manifest: tampered } }), host: snpHost, expect: { result: "workload_digest_mismatch", checks: checks(SNP, { fail: ["workload"] }) } });
  }
  const awsNitro = { provider: "aws-nitro", binding: "workload/v1" };
  vector({ name: "aws-nitro-workload", description: "aws-nitro with workload/v1: the digest stands beside the document.", request: request({ ...awsNitro, evidence: { document: nitroDoc(bound), workload_digest: digest }, policy: NITRO_PIN }), host: nitroHost, expect: { result: "ok", workload_digest: digest, checks: checks(NITRO) } });
  vector({ name: "aws-nitro-workload-digest-missing", description: "A Nitro document with no observed digest beside it.", request: request({ ...awsNitro, evidence: { document: nitroDoc(bound) }, policy: NITRO_PIN }), host: nitroHost, expect: { result: "workload_digest_missing", checks: checks(NITRO, { fail: ["workload"] }) } });
  {
    const compose = '{"name":"browser","services":{}}';
    const composeHash = sha256(ascii(compose));
    const log: DstackEvent[] = [["compose-hash", composeHash]];
    const dstackQuote = intelShaped.quote([[TD.reportData, bound], [TD.mrConfigId, cat(new Uint8Array([1]), composeHash, filled(15, 0))], [TD.rtmr3, dstackRtmr3(log)]]);
    const evidence = { quote: hex(dstackQuote), event_log: dstackEventLog(log), app_compose: compose, workload_digest: digest };
    const DSTACK = "quote tcb no-debug channel-binding nonce key-binding workload rtmr3 compose measurements";
    const phala = { provider: "phala-dstack", binding: "workload/v1", policy: { ...TDX_PIN, workload_manifest: manifest }, collateral: { tdx: intelShaped.collateral } };
    vector({ name: "phala-dstack-workload", description: "A dstack guest with workload/v1: the workload check stands beside the event log and compose checks.", request: request({ ...phala, evidence }), host: tdxHost, expect: { result: "ok", workload_digest: digest, checks: checks(DSTACK) } });
    vector({ name: "phala-dstack-workload-mismatch", description: "The same guest against another pinned workload.", request: request({ ...phala, evidence, expect: { ...session, workload_digest: other }, policy: TDX_PIN }), host: tdxHost, expect: { result: "workload_digest_mismatch", checks: checks(DSTACK, { fail: ["workload"] }) } });
    vector({ name: "phala-dstack-workload-digest-null", description: "A null in the evidence is a field left out, as for the other providers: the digest is missing.", request: request({ ...phala, evidence: { ...evidence, workload_digest: null } }), host: tdxHost, expect: { result: "workload_digest_missing", checks: checks(DSTACK, { fail: ["workload"] }) } });
    for (const [type, value] of Object.entries({ number: 12345, boolean: true, array: [digest], object: { sha256: digest } })) {
      const malformed = `An observed digest that is a JSON ${type} is malformed evidence, not a missing digest`;
      vector({ name: `phala-dstack-workload-digest-${type}`, description: `${malformed}.`, request: request({ ...phala, evidence: { ...evidence, workload_digest: value } }), host: tdxHost, expect: { result: "evidence_malformed" } });
      vector({ name: `browser-tee-workload-digest-${type}`, description: `${malformed}: the same in canonical evidence.`, request: request({ evidence: { snp: snp(snpGood).snp, workload_digest: value } }), host: snpHost, expect: { result: "evidence_malformed" } });
      vector({ name: `aws-nitro-workload-digest-${type}`, description: `${malformed}: the same beside a Nitro document.`, request: request({ ...awsNitro, evidence: { document: nitroDoc(bound), workload_digest: value }, policy: NITRO_PIN }), host: nitroHost, expect: { result: "evidence_malformed" } });
    }
  }
  vector({ name: "digest-not-read-by-the-binding", description: "A workload digest under a binding that does not commit to one: refused, not ignored.", request: request({ provider: "gcp-cvm", binding: "channel/v1", expect: { tls_exporter: hex(exporter), nonce: hex(nonce), workload_digest: digest }, policy: SNP_PIN }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "manifest-not-read-by-the-binding", description: "The same for a manifest.", request: request({ provider: "gcp-cvm", expect: { report_data: hex(bound) } }), host: snpHost, expect: { result: "unsupported_request" } });

  // ----- a rule of the provider's own -----
  const rule = { hash: "sha256", parts: [{ utf8: "acme/v3" }, { expect: "nonce" }, { expect: "workload_digest" }] };
  const ruled = snp(snpReport(sha256(cat(ascii("acme/v3"), nonce, unhex(digest)))));
  const RULE = "quote tcb no-debug guest-policy nonce workload measurements";
  vector({ name: "rule-with-workload-digest", description: "A rule given as data that commits to the nonce and the workload digest.", request: request({ provider: "custom", binding: rule, evidence: ruled, expect: { nonce: hex(nonce), workload_digest: digest } }), host: snpHost, expect: { result: "ok", binding: "rule", workload_digest: digest, checks: checks(RULE) } });
  vector({ name: "rule-with-workload-digest-only", description: "A workload digest is no nonce: a rule of it alone binds the evidence to nobody.", request: request({ provider: "custom", binding: { hash: "sha256", parts: [{ expect: "workload_digest" }] }, expect: { workload_digest: digest } }), host: snpHost, expect: { result: "unsupported_request" } });
  vector({ name: "rule-with-workload-digest-of-another-length", description: "A workload digest is 32 bytes.", request: request({ provider: "custom", binding: { hash: "sha256", parts: [{ expect: "nonce" }, { expect: "workload_digest", bytes: 20 }] }, expect: { nonce: hex(nonce), workload_digest: digest } }), host: snpHost, expect: { result: "unsupported_request" } });

  // ----- measured boot -----
  const boot = tpmBoot(snpGood, validity);
  vector({
    name: "browser-tee-snp-tpm",
    description: "A pinned AK signs the report hash and PCR 4. The TCG2 log replays to that PCR and contains the expected boot digest.",
    request: request({ evidence: { ...snp(snpGood), tpm: boot.evidence }, policy: { ...SNP_PIN, workload_manifest: manifest, tpm: boot.policy } }),
    host: snpHost,
    expect: {
      result: "ok", hardware: "sev-snp", binding: "workload/v1", trust_anchors: "custom", workload_digest: digest, checks: checks(`${SNP} tpm`),
      facts: { tpm: {
        verified: true, trust_anchor: "pinned-ak", ak_subject_cn: "Synthetic TPM AK", ak_spki_sha256: boot.policy.ak_spki_sha256,
        event_log_verified: true, event_count: 1, pcr4_boot_digests: [boot.policy.expected_pcr4_boot_digest], pcrs: boot.policy.pcrs,
      } },
    },
  });
  vector({
    name: "browser-tee-snp-tpm-missing",
    description: "A PCR pin requires a quote even without required: true. A verified SNP workload alone cannot satisfy it.",
    request: request({ policy: { ...SNP_PIN, tpm: { pcrs: boot.policy.pcrs } } }),
    host: snpHost,
    expect: { result: "attestation_rejected", checks: checks(`${SNP} tpm`, { fail: ["tpm"] }) },
  });
  const badSignature = Buffer.from(boot.evidence.signature, "base64");
  badSignature[badSignature.length - 1] = badSignature[badSignature.length - 1]! ^ 1;
  const failTpm = { result: "attestation_rejected", checks: checks(`${SNP} tpm`, { fail: ["tpm"] }) } as const;
  for (const [name, description, policy, quote] of [
    ["ak-only", "An AK pin by itself requires the quote.", { ak_spki_sha256: boot.policy.ak_spki_sha256 }, undefined],
    ["root-only", "A private root by itself requires the quote.", { root_ca_pem: "test" }, undefined],
    ["event-only", "An event digest without a reviewed final PCR 4 value does not establish the boot chain.", { ...boot.policy, pcrs: {} }, boot.evidence],
    ["two-anchors", "Direct AK and CA pin modes are mutually exclusive.", { ...boot.policy, root_ca_pem: "test" }, boot.evidence],
    ["bad-signature", "A correctly encoded signature with a changed scalar does not authenticate the quote.", boot.policy, { ...boot.evidence, signature: badSignature.toString("base64") }],
  ] as const) {
    vector({ name: `browser-tee-snp-tpm-${name}`, description,
      request: request({ evidence: { ...snp(snpGood), tpm: quote }, policy: { ...SNP_PIN, tpm: policy } }),
      host: snpHost, expect: failTpm });
  }
  for (const field of ["ak_spki_sha256", "root_ca_pem", "expected_pcr4_boot_digest"]) {
    vector({ name: `browser-tee-snp-tpm-null-${field}`, description: `An explicit null cannot remove ${field}.`,
      request: request({ policy: { ...SNP_PIN, tpm: { [field]: null } } }),
      host: snpHost, expect: { result: "unsupported_request" } });
  }
  const ukiQuote = intelShaped.quote([[TD.reportData, bound], [TD.rtmr2, filled(48, 0)]]);
  vector({
    name: "browser-tee-tdx-uki",
    description: "Direct UKI boot: the signed RTMR2 is all zero, explicitly pinned, with the UKI exception enabled.",
    request: request({
      evidence: tdx(ukiQuote), collateral: { tdx: intelShaped.collateral },
      policy: { measurements: { allow: [{ ...tdxRule, rtmr2: zero }] }, tdx: { allow_zero_rtmr2_uki: true }, workload_manifest: manifest },
    }),
    host: tdxHost,
    expect: { result: "ok", hardware: "tdx", binding: "workload/v1", trust_anchors: "custom", workload_digest: digest, checks: checks(TDX), measurements: { rtmr2: zero } },
  });

  // EC2 shared tenancy: a synthetic VLEK in the guest's configfs auxblob.
  // AMD supplies the ASVK and ARK separately. The boot check uses a test AK.
  const milan = amdAuthorities("Milan", validity);
  const milanHost = { now: NOW, anchors: { amd_ark_spki_sha256: [spkiSha256(milan.ark.publicKey)] } };
  const vlekReport = (cspId: string) => {
    const vlek = vlekCertificate(milan.asvk, "Milan", tcb, validity, cspId);
    const report = snpSign(snpReportBody({
      version: 3, reportData: bound, tcb: tcbBytes("Milan", tcb), chipId: filled(64, 0), cpuid: [0x19, 0x01, 1], signingKey: 1,
    }), vlek.key);
    const snp = { report: base64(report), cert_table: base64(certTable([{ guid: GUID.vlek, data: vlek.der }])) };
    return { report, evidence: { snp, workload_digest: digest } };
  };
  const shared = vlekReport("synthetic-csp");
  const vlekBoot = tpmBoot(shared.report, validity);
  const vlekPolicy = { ...SNP_PIN, snp: { allowed_signers: ["vlek"] } };
  const ec2 = {
    evidence: shared.evidence, collateral: { snp_certs: [pem(milan.asvk.der), pem(milan.ark.der)] },
    policy: { ...vlekPolicy, tpm: vlekBoot.policy },
  };
  vector({
    name: "browser-tee-aws-vlek",
    description: "Synthetic VLEK with the signed CSP ID, workload binding and a separately pinned TPM boot chain.",
    request: request({ ...ec2, evidence: { ...shared.evidence, tpm: vlekBoot.evidence } }), host: milanHost,
    expect: { result: "ok", hardware: "sev-snp", binding: "workload/v1", trust_anchors: "custom", workload_digest: digest, checks: checks(`${SNP} tpm`), facts: { signer: "vlek", product: "Milan", csp_id: "synthetic-csp", report_data: hex(bound) } },
  });
  vector({
    name: "browser-tee-aws-vlek-firmware-only",
    description: "The VLEK signature and launch measurement alone cannot satisfy a required boot quote.",
    request: request(ec2), host: milanHost, expect: failTpm,
  });
  vector({
    name: "browser-tee-aws-vlek-wrong-signer",
    description: "A matching VCEK guest cannot satisfy a shared-tenancy VLEK policy.",
    request: request({ policy: vlekPolicy }), host: snpHost,
    expect: { result: "attestation_rejected", checks: checks(SNP, { fail: ["guest-policy"] }) },
  });
  vector({
    name: "browser-tee-aws-vlek-invalid-id",
    description: "An otherwise valid test chain with a non-ASCII CSP ID in the VLEK IA5String.",
    request: request({ ...ec2, evidence: vlekReport("bad-ë").evidence, policy: vlekPolicy }), host: milanHost,
    expect: { result: "attestation_rejected", checks: rejectedQuote },
  });

  // A Nitro document binds the full browser transcript through user_data, not the fields binding.
  const pcrPins = { pcr0, pcr1: hex(nitroPcrs().get(1)!), pcr2: hex(nitroPcrs().get(2)!) };
  const nsmPolicy = { measurements: { allow: [pcrPins] }, max_age_seconds: 60 };
  const nsm = (document: string, overrides: Record<string, unknown> = {}) =>
    request({ evidence: { nitro: { document }, workload_digest: digest }, policy: nsmPolicy, ...overrides });
  const nsmChecks = "quote no-debug channel-binding nonce key-binding workload freshness measurements";
  const document = nitroDoc(bound);
  vector({
    name: "browser-tee-aws-nsm",
    description: "A fresh synthetic NSM document with PCR0, PCR1, PCR2 and the browser workload pinned.",
    request: nsm(document), host: nitroHost,
    expect: { result: "ok", hardware: "nitro", binding: "workload/v1", trust_anchors: "custom", workload_digest: digest, checks: checks(nsmChecks), facts: { user_data: hex(bound) } },
  });
  for (const field of ["tls_exporter", "nonce", "public_key"] as const) {
    vector({
      name: `browser-tee-aws-nsm-other-${field}`, description: `The caller expects a different ${field}.`,
      request: nsm(document, { expect: { ...pinned, [field]: "ff".repeat(32) } }), host: nitroHost,
      expect: { result: "attestation_rejected", checks: checks(nsmChecks, { fail: unbound }) },
    });
  }
  vector({
    name: "browser-tee-aws-nsm-other-workload",
    description: "The NSM binds the transcript to a workload outside the caller's pin.",
    request: nsm(document, { expect: { ...pinned, workload_digest: other } }), host: nitroHost,
    expect: { result: "workload_digest_mismatch", checks: checks(nsmChecks, { fail: ["workload"] }) },
  });
  vector({
    name: "browser-tee-aws-nsm-other-pcr",
    description: "Two of three pinned PCRs match. All three are required.",
    request: nsm(document, { policy: { ...nsmPolicy, measurements: { allow: [{ ...pcrPins, pcr2: "ff".repeat(48) }] } } }), host: nitroHost,
    expect: { result: "measurements_changed", checks: checks(nsmChecks, { fail: ["measurements"] }) },
  });
  vector({
    name: "browser-tee-aws-nsm-stale",
    description: "The NSM timestamp is too old even though the certificate remains valid.",
    request: nsm(document), host: { ...nitroHost, now: NOW + 61 },
    expect: { result: "attestation_rejected", checks: checks(nsmChecks, { fail: ["freshness"] }) },
  });
  const nsmFields = { timestampMs: NOW * 1000, certificate: enclave.der, cabundle: authorities.map((x) => x.der), userData: bound };
  vector({
    name: "browser-tee-aws-nsm-debug",
    description: "Debug mode zeros the image PCRs even when a parent instance PCR remains nonzero.",
    request: nsm(base64(nitroDocument({ ...nsmFields, pcrs: nitroPcrs(true) }, enclave.key))), host: nitroHost,
    expect: { result: "attestation_rejected", checks: checks(nsmChecks, { fail: ["no-debug", "measurements"] }) },
  });
  for (const mixed of [false, true]) {
    const payload = nitroPayload(nsmFields);
    payload.set("nitrotpm_pcrs", payload.get("pcrs")!);
    if (!mixed) payload.delete("pcrs");
    vector({
      name: `browser-tee-aws-nitrotpm${mixed ? "-mixed" : ""}`,
      description: "NitroTPM PCRs cannot identify an NSM workload, even beside an enclave PCR map.",
      request: nsm(base64(coseSign1(cbor(payload), enclave.key))), host: nitroHost,
      expect: { result: "evidence_malformed" },
    });
  }
  const historical = "base64:" + real("nitro-evervault-beta-valid.b64").trim();
  const { pcrs } = engine("inspect", { request: { provider: "aws-nitro", evidence: { document: historical } }, host: { now: 1 } }).summary;
  vector({
    name: "browser-tee-aws-unrelated-real-document",
    description: "The production-mode Evervault document has the genuine AWS chain and matching measurements but no browser transcript in user_data.",
    request: nsm(historical, { policy: { measurements: { allow: [{ pcr0: pcrs[0], pcr1: pcrs[1], pcr2: pcrs[2] }] }, max_age_seconds: 60 } }),
    host: { now: 1665651487 },
    expect: { result: "attestation_rejected", trust_anchors: "production", checks: checks(nsmChecks, { fail: unbound }) },
  });
}

// ---------- write ----------
if (problems > 0) {
  console.error(`\n${problems} disagreement(s) between the expectations and the engine. Nothing was written.`);
  process.exit(1);
}
if (process.argv.includes("--dry-run")) {
  console.log(`${[...files.values()].reduce((n, f) => n + f.vectors.length, 0)} vectors agree with the engine. Nothing was written (--dry-run).`);
  process.exit(0);
}
let total = 0;
for (const [file, content] of files) {
  writeFileSync(new URL(file, dir), `${JSON.stringify(content, null, 1)}\n`);
  total += content.vectors.length;
  console.log(`${file}: ${content.vectors.length} vectors`);
}
console.log(`${total} vectors written, each checked against the engine`);
