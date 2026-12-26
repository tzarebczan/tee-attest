// Layer 3: providers (UNIVERSAL §9).
//
// An adapter turns one provider's wire format into hardware evidence and a binding rule.
// It decides nothing: every check runs in the engine, the same for every provider. A provider
// can also be registered by the host as data, with no code: a descriptor names the hardware
// it attests with and the report-data rule it uses.

import { type Binding, type DstackSigner, resolveBinding, validateHardware } from "./bindings.ts";
import { binary, certificates, hexDecode } from "./encoding.ts";
import { HARDWARE_KINDS, type HardwareEvidence, type HardwareKind } from "./hardware.ts";
import { type Json, JsonError, asString, field, isObject, parseJson } from "./json.ts";
import { type Host, type ProviderDescriptor, type Reader, type Request, Unreadable, VerifyError, anyValue, list, maybe, required, string, struct, withDefault } from "./model.ts";
import { certTable } from "./snp.ts";
import type { ProviderInfo } from "./types.ts";
import { isDigest } from "./workload.ts";
import { Cert } from "./x509.ts";

/** What a dstack workload adds to a TDX quote (SPEC §5.8, §5.9). */
export interface DstackWorkload {
  /** The runtime event log: a JSON array, or JSON text of one. */
  eventLog?: Json;
  appCompose?: string;
  /** What the report says the compose hash is. Shown in a detail, never used. */
  claimedComposeHash?: string;
}

export interface Bundle {
  hardware: HardwareEvidence;
  binding: Binding;
  /** Set when the evidence describes a dstack workload: adds the `rtmr3` and `compose` checks. */
  dstack?: DstackWorkload;
  /** Set when the provider's evidence should carry GPU evidence: whether it does. Adds the `gpu` check. */
  gpu?: boolean;
  /** The workload digest the guest says it runs: a claim, until the binding commits to it and it is the pinned one. */
  workloadDigest?: string;
}

export interface Adapter {
  info(): ProviderInfo;
  /** Read `request.evidence`. Throws VerifyError `evidence_malformed` for a shape this provider never sends. */
  bundle(request: Request): Bundle;
}

const MAX_EVIDENCE = 64 * 1024;

// ---------- canonical evidence ----------

const oneOrMany: Reader<string[]> = (value) => {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.map(string);
  throw new Unreadable("certs must be a string or a list of strings");
};

interface CanonicalEvidence {
  tdx?: { quote: string };
  snp?: { report: string; certs: string[]; cert_table?: string; product?: string };
  nitro?: { document: string };
  event_log?: Json;
  app_compose?: string;
  workload_digest?: string;
}

/** The digest a guest says it runs. One that is not a digest is malformed evidence. */
function claimedDigest(claim: string | undefined, provider: string): { workloadDigest?: string } {
  if (claim === undefined) return {};
  if (!isDigest(claim)) throw VerifyError.malformed(`${provider}: workload_digest is not 64 lowercase hex characters`);
  return { workloadDigest: claim };
}

// Evidence is free-form JSON before an adapter reads it: of a field written twice the last
// value has already won, as in the Rust engine, so these shapes do not refuse a repeat.
const fromEvidence = { denyRepeated: false };

const canonicalEvidence = struct<CanonicalEvidence>(
  {
    tdx: maybe(struct<{ quote: string }>({ quote: required(string) }, fromEvidence)),
    snp: maybe(
      struct<{ report: string; certs: string[]; cert_table?: string; product?: string }>(
        {
          report: required(string),
          certs: withDefault(oneOrMany, () => []),
          cert_table: maybe(string),
          product: maybe(string),
        },
        fromEvidence,
      ),
    ),
    nitro: maybe(struct<{ document: string }>({ document: required(string) }, fromEvidence)),
    event_log: maybe(anyValue),
    app_compose: maybe(string),
    workload_digest: maybe(string),
  },
  fromEvidence,
);

/** Run a reader on evidence: what does not read is `evidence_malformed`. */
function readEvidence<T>(read: Reader<T>, evidence: Json, what: string): T {
  try {
    return read(evidence);
  } catch (error) {
    if (!(error instanceof Unreadable)) throw error;
    throw VerifyError.malformed(`${what}: ${error.message}`);
  }
}

/**
 * The canonical evidence shape (UNIVERSAL §3.2): exactly one of `tdx`, `snp`, `nitro`, and
 * for a dstack workload `event_log` and `app_compose` beside `tdx`, and optionally the
 * `workload_digest` the guest says it runs.
 */
export function canonical(evidence: Json, allowed: readonly string[], provider: string): { hardware: HardwareEvidence; workload?: DstackWorkload; claimed: { workloadDigest?: string } } {
  const parsed = readEvidence(canonicalEvidence, evidence, `${provider}: the evidence object is not in the canonical shape`);
  const workload: DstackWorkload | undefined =
    parsed.event_log !== undefined || parsed.app_compose !== undefined
      ? { ...(parsed.event_log !== undefined ? { eventLog: parsed.event_log } : {}), ...(parsed.app_compose !== undefined ? { appCompose: parsed.app_compose } : {}) }
      : undefined;
  let hardware: HardwareEvidence;
  if (parsed.tdx && !parsed.snp && !parsed.nitro) {
    hardware = { kind: "tdx", body: binary("tdx.quote", parsed.tdx.quote, MAX_EVIDENCE), certs: [] };
  } else if (parsed.snp && !parsed.tdx && !parsed.nitro) {
    const certs: Uint8Array[] = [];
    parsed.snp.certs.forEach((text, i) => certs.push(...certificates(`snp.certs[${i}]`, text)));
    if (parsed.snp.cert_table !== undefined) {
      // A table may carry entries that are not certificates. The chain is verified whatever its source, so those are left out.
      certs.push(...certTable(binary("snp.cert_table", parsed.snp.cert_table, MAX_EVIDENCE)).filter((der) => Cert.tryParse(der) !== undefined));
    }
    hardware = { kind: "sev-snp", body: binary("snp.report", parsed.snp.report, MAX_EVIDENCE), certs, ...(parsed.snp.product !== undefined ? { productHint: parsed.snp.product } : {}) };
  } else if (parsed.nitro && !parsed.tdx && !parsed.snp) {
    hardware = { kind: "nitro", body: binary("nitro.document", parsed.nitro.document, MAX_EVIDENCE), certs: [] };
  } else throw VerifyError.malformed(`${provider}: the evidence object must have exactly one of tdx, snp, nitro`);
  if (!allowed.includes(hardware.kind)) throw VerifyError.unsupported(`${provider} does not attest with ${hardware.kind}; it uses ${allowed.join(", ")}`);
  if (workload && hardware.kind !== "tdx") throw VerifyError.unsupported("event_log and app_compose describe a dstack workload, which needs a TDX quote");
  return { hardware, ...(workload ? { workload } : {}), claimed: claimedDigest(parsed.workload_digest, provider) };
}

// ---------- dstack enclave reports (NEAR AI, Venice) ----------

const DSTACK_EVIDENCE = '{ role: "model" | "gateway", report: one enclave\'s report as the provider returned it (SPEC §3) }';

const dstackGaps = (): string[] => [
  "The gpu check needs NVIDIA's service, which this offline engine cannot reach: it fails here unless the policy lists gpu in optional_checks. The language packages' Attestor judges it (SPEC §4).",
  "One enclave per request. The whole attestation (gateway plus every model enclave, pins, reply signatures) is the Attestor's (SPEC §7, §9).",
  "GPU evidence is not bound to the TD (SPEC §13).",
];

const envelope = struct<{ role: string; report: Json }>({ role: required(string), report: required(anyValue) }, fromEvidence);

const strip0x = (value: string): string => (value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value).replace(/[A-Z]/g, (c) => c.toLowerCase());

const isHex = (value: string, length: number): boolean => value.length === length && /^[0-9a-fA-F]*$/.test(value);

/** The first of these fields that is set. A field that is set and not a string is malformed evidence. */
function text(provider: string, report: Json, names: string[]): string | undefined {
  for (const name of names) {
    const value = field(report, name);
    if (value === undefined || value === null) continue;
    if (typeof value === "string") return value;
    throw VerifyError.malformed(`${provider}: ${name} is not a string`);
  }
  return undefined;
}

const parseOrUndefined = (jsonText: string): Json | undefined => {
  try {
    return parseJson(jsonText);
  } catch (error) {
    if (!(error instanceof JsonError)) throw error;
    return undefined;
  }
};

function dstackBundle(provider: string, request: Request, roles: string[]): Bundle {
  const { role, report } = readEvidence(envelope, request.evidence, `${provider}: evidence must be {"role", "report"}`);
  if (!roles.includes(role)) throw VerifyError.unsupported(`${provider}: role ${JSON.stringify(role)} is not one of ${roles.join(", ")}`);
  const gateway = role === "gateway";
  if (!isObject(report)) throw VerifyError.malformed(`${provider}: the enclave report is not an object`);
  const malformed = (what: string): VerifyError => VerifyError.malformed(`${provider}: ${what}`);

  const address = strip0x(text(provider, report, ["signing_address"]) ?? "");
  if (!isHex(address, 40)) throw malformed("signing_address is missing or not an address");
  const quoteText = text(provider, report, ["intel_quote"]) ?? "";
  if (quoteText === "") throw malformed("intel_quote is missing");
  const quote = hexDecode(strip0x(quoteText));
  if (!quote) throw malformed("intel_quote is not hex");
  const echoedNonce = (text(provider, report, ["request_nonce", "nonce"]) ?? "").replace(/[A-Z]/g, (c) => c.toLowerCase());
  if (echoedNonce === "") throw malformed("the report does not echo a nonce");
  const payload = field(report, "nvidia_payload");
  if (payload !== undefined && payload !== null && typeof payload !== "string") throw malformed("nvidia_payload is not JSON text");
  const gpuPresent = typeof payload === "string" && payload !== "";
  const key = text(provider, report, ["signing_public_key", "signing_key"]);
  const strippedKey = key === undefined ? undefined : strip0x(key);
  const publicKey = strippedKey === undefined ? undefined : isHex(strippedKey, 128) ? `04${strippedKey}` : isHex(strippedKey, 130) && strippedKey.startsWith("04") ? strippedKey : undefined;
  const fingerprint = text(provider, report, ["tls_cert_fingerprint"]);
  const claimedTlsFingerprint = fingerprint === undefined ? undefined : strip0x(fingerprint);

  const info = field(report, "info");
  const rawTcbInfo = field(info, "tcb_info");
  const parsedTcbInfo = typeof rawTcbInfo === "string" ? parseOrUndefined(rawTcbInfo) : rawTcbInfo;
  const tcbInfo = isObject(parsedTcbInfo) ? parsedTcbInfo : undefined;
  const ownLog = field(report, "event_log");
  const eventLog = ownLog !== undefined && ownLog !== null ? ownLog : field(tcbInfo, "event_log");
  const appCompose = asString(field(tcbInfo, "app_compose"));
  const claimed = asString(field(info, "compose_hash"));

  const signer: DstackSigner = {
    address,
    gateway,
    echoedNonce,
    ...(publicKey !== undefined ? { publicKey } : {}),
    ...(claimedTlsFingerprint !== undefined ? { claimedTlsFingerprint } : {}),
  };
  const dstack: DstackWorkload = {
    ...(eventLog !== undefined ? { eventLog } : {}),
    ...(appCompose !== undefined ? { appCompose } : {}),
    ...(claimed !== undefined ? { claimedComposeHash: strip0x(claimed) } : {}),
  };
  const bundle: Bundle = { hardware: { kind: "tdx", body: quote, certs: [] }, binding: { kind: "dstack-signer", signer }, dstack };
  if (!gateway && (request.policy.require_gpu || gpuPresent)) bundle.gpu = gpuPresent;
  return bundle;
}

// ---------- the built-in adapters ----------

const ALL_KINDS: string[] = [...HARDWARE_KINDS];

/** An adapter that reads the canonical evidence shape and offers these bindings, the first by default. */
function canonicalAdapter(info: ProviderInfo): Adapter {
  return {
    info: () => info,
    bundle(request) {
      const { hardware, workload, claimed } = canonical(request.evidence, info.hardware, info.id);
      return { hardware, binding: resolveBinding(request.binding, info.bindings, info.id), ...claimed, ...(workload ? { dstack: workload } : {}) };
    },
  };
}

function dstackAdapter(info: ProviderInfo, roles: string[]): Adapter {
  return {
    info: () => info,
    bundle(request) {
      if (request.binding !== undefined) throw VerifyError.unsupported(`${info.id} has one binding, the dstack signer rule; remove \`binding\``);
      return dstackBundle(info.id, request, roles);
    },
  };
}

const near = dstackAdapter(
  { id: "near", title: "NEAR AI Cloud", status: "supported", hardware: ["tdx"], evidence: DSTACK_EVIDENCE, bindings: ["dstack-signer"], gaps: dstackGaps(), builtin: true },
  ["model", "gateway"],
);

const venice = dstackAdapter(
  {
    id: "venice",
    title: "Venice",
    status: "supported",
    hardware: ["tdx"],
    evidence: DSTACK_EVIDENCE.replace(' | "gateway"', ""),
    bindings: ["dstack-signer"],
    gaps: [...dstackGaps(), "Venice's dstack-v1 wire does not bind the reply key (SPEC §13)."],
    builtin: true,
  },
  ["model"],
);

const PHALA_INFO: ProviderInfo = {
  id: "phala-dstack",
  title: "Phala Cloud / dstack",
  status: "preview",
  hardware: ["tdx"],
  evidence: "{ quote, event_log, app_compose } as the dstack guest agent returns them (GetQuote, Info); event_log and app_compose may instead sit in tcb_info. workload_digest goes with the workload/v1 binding. Other fields are ignored.",
  bindings: ["raw", "channel/v1", "workload/v1", "rule"],
  gaps: [
    "Built from dstack's published formats and checked against recorded NEAR AI dstack evidence; not yet run against Phala Cloud's own endpoints.",
    "Phala's ACI/1 statement and signed per-response receipts are not read.",
    "The KMS and key-provider events are replayed into RTMR3 but not judged; pin os_image_hash and compose_hash with an allow rule.",
  ],
  builtin: true,
};

/** Evidence as the dstack guest agent returns it. It is read loosely: a deployment adds fields of its own around these. */
const phalaDstack: Adapter = {
  info: () => PHALA_INFO,
  bundle(request) {
    const evidence = request.evidence;
    const quoteText = asString(field(evidence, "quote"));
    if (quoteText === undefined) throw VerifyError.malformed("phala-dstack: quote is missing or not a string");
    const quote = binary("quote", quoteText, MAX_EVIDENCE);
    const rawTcbInfo = field(evidence, "tcb_info");
    const tcbInfo = typeof rawTcbInfo === "string" ? parseOrUndefined(rawTcbInfo) : isObject(rawTcbInfo) ? rawTcbInfo : undefined;
    const fromEither = (name: string): Json | undefined => {
      const own = field(evidence, name);
      return own !== undefined && own !== null ? own : field(tcbInfo, name);
    };
    const binding = resolveBinding(request.binding, PHALA_INFO.bindings, "phala-dstack");
    const eventLog = fromEither("event_log");
    const appCompose = asString(fromEither("app_compose"));
    // As the canonical reader has it: null is absent, any other type is malformed.
    const digest = field(evidence, "workload_digest") ?? undefined;
    if (digest !== undefined && typeof digest !== "string") throw VerifyError.malformed("phala-dstack: workload_digest is not a string");
    return {
      hardware: { kind: "tdx", body: quote, certs: [] },
      binding,
      ...claimedDigest(digest, "phala-dstack"),
      dstack: { ...(eventLog !== undefined ? { eventLog } : {}), ...(appCompose !== undefined ? { appCompose } : {}) },
    };
  },
};

const gcpCvm = canonicalAdapter({
  id: "gcp-cvm",
  title: "Google Cloud Confidential VM",
  status: "preview",
  hardware: ["tdx", "sev-snp"],
  evidence: "{ tdx: { quote } } with configfs-tsm's outblob, or { snp: { report, cert_table } } with outblob and auxblob, and workload_digest for the workload/v1 binding",
  bindings: ["raw", "channel/v1", "workload/v1", "rule"],
  gaps: [
    "Live checks cover Google Cloud C3 TDX and N2D SEV-SNP, not all machine types or guest images.",
    "Google's signed firmware reference values (the launch endorsement for MRTD / MEASUREMENT) are not read: pin the measurement with an allow rule.",
    "The go-tpm-tools protobuf vTPM wrapper is not read; pass the TEE report directly with optional evidence.tpm (raw TPM2_Quote + AK cert + TCG2 event log) verified via policy.tpm.",
    "A stock image extends no RTMR3 events, so nothing below the firmware and kernel measurements says which workload runs.",
  ],
  builtin: true,
});

const AWS_NITRO_INFO: ProviderInfo = {
  id: "aws-nitro",
  title: "AWS Nitro Enclaves",
  status: "supported",
  hardware: ["nitro"],
  evidence: '{ document } with the COSE_Sign1 attestation document (base64 needs the "base64:" prefix), and workload_digest for the workload/v1 binding',
  bindings: ["fields", "channel/v1", "workload/v1", "rule"],
  gaps: [
    "PCR values say which enclave image runs only if you built or reviewed that image: pin pcr0, pcr1, pcr2 (and pcr8 for a signed image) with an allow rule.",
    "AWS publishes no revocation list for the enclave certificates; they are short-lived instead (about three hours).",
    "Nitro has no TCB status, so there is no tcb check.",
  ],
  builtin: true,
};

const nitroEvidence = struct<{ document: string; workload_digest?: string }>({ document: required(string), workload_digest: maybe(string) }, fromEvidence);

const awsNitro: Adapter = {
  info: () => AWS_NITRO_INFO,
  bundle(request) {
    const { document, workload_digest } = readEvidence(nitroEvidence, request.evidence, 'aws-nitro: evidence must be {"document"}');
    const body = binary("document", document, MAX_EVIDENCE);
    return { hardware: { kind: "nitro", body, certs: [] }, binding: resolveBinding(request.binding, AWS_NITRO_INFO.bindings, "aws-nitro"), ...claimedDigest(workload_digest, "aws-nitro") };
  },
};

const tank = canonicalAdapter({
  id: "tank",
  title: "Tank Machines",
  status: "preview",
  hardware: ["tdx", "sev-snp"],
  evidence: "{ tdx: { quote }, event_log?, app_compose? } or { snp: { report, certs | cert_table } }, and workload_digest for the workload/v1 binding",
  bindings: ["raw", "channel/v1", "workload/v1", "rule"],
  gaps: [
    "Not yet run against a Tank Machine on real hardware.",
    "Only the hardware evidence and the report data are judged here. The Tank client checks the session profile and the release the Machine runs.",
  ],
  builtin: true,
});

const sandbox = canonicalAdapter({
  id: "sandbox",
  title: "Confidential sandbox (attested TLS)",
  status: "preview",
  hardware: ALL_KINDS,
  evidence: "{ tdx: { quote } } | { snp: { report, certs | cert_table } } | { nitro: { document } }, fetched over the TLS connection that is being bound, and workload_digest for the workload/v1 binding",
  bindings: ["channel/v1", "workload/v1", "rule"],
  gaps: [
    "The caller must compute the TLS exporter on its own connection. A browser page cannot (fetch does not expose it); a server runtime can.",
    "TLS 1.3 only: the exporter of earlier versions does not bind the handshake without extended master secret.",
    "Tested end to end with synthetic hardware evidence over real TLS 1.3 connections, not yet with a sandbox on real hardware.",
  ],
  builtin: true,
});

/** One binding only: a request that pins no workload fails, and there is no weaker verdict to fall back to. */
const browserTee = canonicalAdapter({
  id: "browser-tee",
  title: "browser-tee (confidential browser)",
  status: "preview",
  hardware: ALL_KINDS,
  evidence: "{ tdx: { quote } } | { snp: { report, certs | cert_table } } | { nitro: { document } }, with workload_digest: the imageDigest the guest answered with",
  bindings: ["workload/v1"],
  gaps: [
    "The guest itself writes the workload digest into its report data. It is worth what the pinned boot chain is worth: when the measurements do not cover the root filesystem (dm-verity with its root hash in the measured kernel command line), whoever can change the disk can claim any digest.",
    "On Google Cloud SEV-SNP the launch measurement covers firmware only. Pin the boot chain separately; the Shielded VM vTPM adds trust in Google.",
    "Live workload/v1 checks cover browser-tee v023 on GCP C3 and N2D. AWS has offline coverage only. EC2 firmware and a VLEK signer alone cannot identify the browser. NitroTPM cannot replace an NSM document.",
  ],
  builtin: true,
});

const CUSTOM_OFFERED = ["raw", "fields", "channel/v1", "workload/v1", "rule"];

const CUSTOM_INFO: ProviderInfo = {
  id: "custom",
  title: "Any provider (canonical evidence)",
  status: "supported",
  hardware: ALL_KINDS,
  evidence: "{ tdx: { quote } } | { snp: { report, certs | cert_table } } | { nitro: { document } }, optionally event_log and app_compose with tdx, and workload_digest for the workload/v1 binding",
  bindings: CUSTOM_OFFERED,
  gaps: ["Nothing provider-specific is known here: the binding and the measurements to accept are the caller's to state."],
  builtin: true,
};

const custom: Adapter = {
  info: () => CUSTOM_INFO,
  bundle(request) {
    const { hardware, workload, claimed } = canonical(request.evidence, CUSTOM_INFO.hardware, "custom");
    // Nitro's own fields are its default; TDX and SEV-SNP default to the exact report data.
    const binding = resolveBinding(request.binding ?? (hardware.kind === "nitro" ? "fields" : "raw"), CUSTOM_OFFERED, "custom");
    return { hardware, binding, ...claimed, ...(workload ? { dstack: workload } : {}) };
  },
};

/** A provider registered by the host as data. */
function described(descriptor: ProviderDescriptor): Adapter {
  return {
    info: () => ({
      id: descriptor.id,
      title: descriptor.title === "" ? descriptor.id : descriptor.title,
      status: "supported",
      hardware: [...descriptor.hardware],
      evidence: CUSTOM_INFO.evidence,
      bindings: [typeof descriptor.binding === "string" ? descriptor.binding : "rule"],
      gaps: [...descriptor.gaps],
      builtin: false,
    }),
    bundle(request) {
      const id = descriptor.id;
      if (request.binding !== undefined) throw VerifyError.unsupported(`${id} has one binding, fixed when it was registered; remove \`binding\``);
      const { hardware, workload, claimed } = canonical(request.evidence, descriptor.hardware, id);
      const binding = resolveBinding(descriptor.binding, CUSTOM_OFFERED, id);
      const dstack = descriptor.dstack ? (workload ?? {}) : workload;
      return { hardware, binding, ...claimed, ...(dstack ? { dstack } : {}) };
    },
  };
}

/** The built-in adapters, in the order `providers` lists them. */
export const BUILTIN: readonly Adapter[] = [near, venice, phalaDstack, gcpCvm, awsNitro, tank, sandbox, browserTee, custom];

const validId = (id: string): boolean => /^[a-z0-9-]{2,40}$/.test(id) && !id.startsWith("-");

/** Refuse a host registry that is malformed or would shadow a built-in provider. */
export function validateHost(host: Host): void {
  const seen: string[] = [];
  for (const descriptor of host.providers) {
    const id = descriptor.id;
    const shown = JSON.stringify(id);
    if (!validId(id)) throw VerifyError.unsupported(`provider id ${shown} must be 2 to 40 of a-z, 0-9 and '-'`);
    if (BUILTIN.some((adapter) => adapter.info().id === id) || seen.includes(id)) throw VerifyError.unsupported(`provider ${shown} is already registered`);
    seen.push(id);
    if (descriptor.hardware.length === 0 || descriptor.hardware.some((kind) => !HARDWARE_KINDS.includes(kind as HardwareKind))) {
      throw VerifyError.unsupported(`provider ${shown}: hardware must name some of ${HARDWARE_KINDS.join(", ")}`);
    }
    if (descriptor.dstack && descriptor.hardware.some((kind) => kind !== "tdx")) throw VerifyError.unsupported(`provider ${shown}: a dstack workload needs TDX only`);
    const binding = resolveBinding(descriptor.binding, CUSTOM_OFFERED, id);
    for (const hardware of descriptor.hardware) validateHardware(binding, hardware);
  }
}

/** Every provider this engine can verify: the built-in ones, then the host's. */
export function listProviders(host: Host): ProviderInfo[] {
  validateHost(host);
  return [...BUILTIN.map((adapter) => adapter.info()), ...host.providers.map((descriptor) => described(descriptor).info())].map((info) => structuredCloneInfo(info));
}

const structuredCloneInfo = (info: ProviderInfo): ProviderInfo => ({ ...info, hardware: [...info.hardware], bindings: [...info.bindings], gaps: [...info.gaps] });

/** The adapter for a provider id: built-in first, then the host's registry. */
export function findProvider(id: string, host: Host): Adapter {
  validateHost(host);
  const builtin = BUILTIN.find((adapter) => adapter.info().id === id);
  if (builtin) return builtin;
  const descriptor = host.providers.find((d) => d.id === id);
  if (descriptor) return described(descriptor);
  const known = [...BUILTIN.map((adapter) => adapter.info().id), ...host.providers.map((d) => d.id)];
  throw VerifyError.unsupported(`unknown provider ${JSON.stringify(id)}; known: ${known.join(", ")}`);
}
