// The engine: one request in, one verdict out (UNIVERSAL §6).
//
// The order of the checks is fixed and the same for every provider. `quote` is first, and
// when it fails it is the only check: nothing the evidence says is read as fact before the
// vendor's signature holds.

import { type Expected, bindingName, commitsToWorkload, evaluateBinding, parseExpected, validateBinding } from "./bindings.ts";
import { type DstackEvent, EventLogError, composeHashOf, decodeEventLog, eventValue, replayRtmr3 } from "./dstack.ts";
import { certificates, hexDecode, hexEncode, shortHex } from "./encoding.ts";
import { tls13ExporterBytes } from "./exporter.ts";
import { HARDWARE_KINDS, HardwareError, type HardwareEvidence, type HardwareFacts, type Inspection as HardwareInspection } from "./hardware.ts";
import { type Json, JsonError, parseJson } from "./json.ts";
import { BINDING_CHECKS, type Host, type Policy, type Request, Unreadable, VerifyError, call as readCall, exporterCall, hostOnly, requirePinnedGuest, validatePolicy, workloadDigestCall } from "./model.ts";
import * as nitro from "./nitro.ts";
import { type Adapter, type Bundle, type DstackWorkload, findProvider, listProviders } from "./providers.ts";
import * as snp from "./snp.ts";
import * as tdx from "./tdx.ts";
import { AMD_ARK_SPKI_SHA256, AWS_NITRO_ROOT_DER_SHA256, amdRoots, intelRoot, nitroRoots } from "./trust.ts";
import type { Check, CheckName, ErrorInfo, Inspection, ProviderInfo, Verdict, VersionInfo } from "./types.ts";
import { type WorkloadClaim, judgeWorkload, workloadDigest } from "./workload.ts";

/** The package version: this implementation has no version of its own. */
export const ENGINE = { name: "tee-attest-js", version: "0.1.0" } as const;

/** Nitro's clock and ours may differ by this much before a document counts as from the future. */
const CLOCK_SKEW_SECONDS = 60n;
const U64_MAX = (1n << 64n) - 1n;

const errorInfo = (error: VerifyError): ErrorInfo => error.toJSON() as ErrorInfo;

function failed(provider: string, error: VerifyError): Verdict {
  return { ok: false, result: error.code, provider, trust_anchors: "production", checks: [], facts: {}, measurements: {}, error: errorInfo(error), engine: { ...ENGINE } };
}

interface Prepared {
  bundle: Bundle;
  expected: Expected;
  /** Set when the binding commits to a workload digest. */
  workload?: WorkloadClaim;
}

/**
 * What the request pins and what the evidence names, for a binding that commits to a workload.
 * `manifest`: the digest of `policy.workload_manifest`.
 */
function workloadClaim(bundle: Bundle, request: Request, manifest: string | undefined): WorkloadClaim | undefined {
  if (!commitsToWorkload(bundle.binding)) {
    if (manifest === undefined) return undefined;
    throw VerifyError.unsupported(`policy.workload_manifest is not checked by the ${bindingName(bundle.binding)} binding of this request; remove it or use the workload/v1 binding`);
  }
  requirePinnedGuest(request.policy, bundle.hardware.kind);
  const pinned = request.expect.workload_digest ?? manifest;
  const observed = bundle.workloadDigest;
  return { ...(pinned !== undefined ? { pinned } : {}), ...(manifest !== undefined ? { manifest } : {}), ...(observed !== undefined ? { observed } : {}) };
}

function prepare(adapter: Adapter, request: Request): Prepared {
  validatePolicy(request.policy);
  // Validated and hashed once, before the evidence is read: a bad manifest is the first error.
  const given = request.policy.workload_manifest;
  const manifest = given === undefined ? undefined : workloadDigest(given);
  const bundle = adapter.bundle(request);
  const expected = parseExpected(request.expect);
  validateBinding(bundle.binding, expected, bundle.hardware.kind);
  const workload = workloadClaim(bundle, request, manifest);
  // The hash is checked over the digest the evidence names, so that a guest running another
  // workload is told apart from evidence bound to nobody. `workload` compares it with the pin.
  const hashed = workload?.observed ?? workload?.pinned;
  if (hashed !== undefined) expected.workload_digest = hexDecode(hashed)!;
  if (bundle.dstack && bundle.hardware.kind !== "tdx") throw VerifyError.unsupported("a dstack workload needs a TDX quote");
  if (request.policy.max_age_seconds !== undefined && bundle.hardware.kind !== "nitro") {
    throw VerifyError.unsupported(
      "policy.max_age_seconds is for Nitro documents, which carry a timestamp: a TDX quote or an SEV-SNP report has none, and its freshness comes from the nonce",
    );
  }
  const collateral = request.collateral;
  if (collateral) {
    if (bundle.hardware.kind === "tdx" && collateral.tdx !== undefined) bundle.hardware.collateral = collateral.tdx;
    if (bundle.hardware.kind === "sev-snp") {
      collateral.snp_certs.forEach((text, i) => bundle.hardware.certs.push(...certificates(`collateral.snp_certs[${i}]`, text)));
    }
  }
  return { bundle, expected, ...(workload ? { workload } : {}) };
}

async function verifyHardware(evidence: HardwareEvidence, host: Host): Promise<HardwareFacts> {
  if (evidence.kind === "tdx") return tdx.verify(evidence, host);
  if (evidence.kind === "sev-snp") return snp.verify(evidence, host);
  return nitro.verify(evidence, host);
}

function inspectHardware(evidence: HardwareEvidence): HardwareInspection {
  if (evidence.kind === "tdx") return tdx.inspect(evidence);
  if (evidence.kind === "sev-snp") return snp.inspect(evidence);
  return nitro.inspect(evidence);
}

const VENDOR = {
  tdx: "Intel's check of the quote failed",
  "sev-snp": "AMD's signature chain on the report failed",
  nitro: "AWS's signature chain on the document failed",
} as const;

type Add = (name: CheckName, ok: boolean, detail: string) => void;

function quoteDetail(facts: HardwareFacts): string {
  const roots = facts.customAnchors ? " (roots set by the host, not the vendor's)" : "";
  const details = facts.details;
  if (details.kind === "tdx") return `Intel DCAP signature chain verified${roots}`;
  if (details.kind === "snp") return `AMD signature chain verified: report signed by the ${details.signer.toUpperCase()} of a ${details.product} processor, up to the pinned root${roots}`;
  return `AWS Nitro signature chain verified up to the pinned root${roots}`;
}

function debugDetail(facts: HardwareFacts): string {
  if (facts.details.kind === "tdx") return "a DEBUG TD: its host can read its memory";
  if (facts.details.kind === "snp") return "the guest policy allows debugging: its host can read its memory";
  return "a debug-mode enclave (PCR0 is zero): its parent instance can read its console and memory";
}

function tcb(facts: HardwareFacts, policy: Policy, add: Add): void {
  const details = facts.details;
  if (details.kind === "tdx") {
    const advisories = details.advisoryIds.length === 0 ? "" : `, advisories ${details.advisoryIds.join(",")}`;
    const number = details.tcbEvaluationDataNumber;
    const min = policy.tdx.min_tcb_evaluation_data_number;
    // A floor that cannot be compared fails: the collateral's age is then unknown.
    const recent = min === undefined || (number !== undefined && number >= min);
    const floor = min === undefined ? "" : ` (the policy asks for at least ${min})`;
    add("tcb", recent && policy.allowed_tcb_statuses.includes(details.tcbStatus), `TCB status ${details.tcbStatus}${advisories}, judged with Intel's TCB evaluation ${number ?? "unknown"}${floor}`);
  } else if (details.kind === "snp") {
    const reported = details.reportedTcb;
    const shown = `${reported.fmc === undefined ? "" : `fmc ${reported.fmc}, `}bootloader ${reported.bootloader}, tee ${reported.tee}, snp ${reported.snp}, microcode ${reported.microcode}`;
    const min = policy.snp.min_tcb;
    if (!min) {
      add("tcb", true, `reported TCB ${shown}; the policy sets no minimum (AMD publishes no TCB status)`);
      return;
    }
    if (min.fmc !== undefined && reported.fmc === undefined) {
      add("tcb", false, `the policy sets a minimum fmc and a ${details.product} processor reports none: a minimum TCB is for one product (reported TCB ${shown})`);
      return;
    }
    const ok =
      reported.bootloader >= min.bootloader &&
      reported.tee >= min.tee &&
      reported.snp >= min.snp &&
      reported.microcode >= min.microcode &&
      (min.fmc === undefined || (reported.fmc !== undefined && reported.fmc >= min.fmc));
    add("tcb", ok, `reported TCB ${shown} against the policy's minimum`);
  }
}

/** SEV-SNP: what the guest policy allows, and where the report was requested from. */
function guestPolicy(facts: HardwareFacts, policy: Policy, add: Add): void {
  const details = facts.details;
  if (details.kind !== "snp") return;
  const want = policy.snp;
  const problems: string[] = [];
  if ((details.policy & snp.POLICY_MIGRATE_MA) !== 0n && !want.allow_migration_agent) problems.push("the guest may be moved by a migration agent");
  if (want.require_single_socket && (details.policy & snp.POLICY_SINGLE_SOCKET) === 0n) problems.push("the guest is not held to a single socket");
  if (details.guestSvn < want.min_guest_svn) problems.push(`guest SVN ${details.guestSvn} is below ${want.min_guest_svn}`);
  if (want.max_vmpl !== undefined && details.vmpl > want.max_vmpl) problems.push(`the report was asked from VMPL ${details.vmpl}, above ${want.max_vmpl}`);
  if (want.allowed_products && !want.allowed_products.includes(details.product)) problems.push(`a ${details.product} processor is not accepted`);
  if (want.allowed_signers && !want.allowed_signers.includes(details.signer)) problems.push(`a report signed by a ${details.signer.toUpperCase()} is not accepted`);
  const detail = problems.length === 0 ? `guest policy 0x${details.policy.toString(16)}, VMPL ${details.vmpl}, guest SVN ${details.guestSvn}` : problems.join("; ");
  add("guest-policy", problems.length === 0, detail);
}

/** Nitro documents carry a timestamp. With `max_age_seconds` the document must be recent. */
function freshness(facts: HardwareFacts, policy: Policy, host: Host, add: Add): void {
  if (facts.details.kind !== "nitro" || policy.max_age_seconds === undefined) return;
  const made = facts.details.timestampMs / 1000n;
  // The sum wraps at 64 bits, as it does in the Rust engine's release build.
  if (made > ((host.now + CLOCK_SKEW_SECONDS) & U64_MAX)) {
    add("freshness", false, `the document is dated ${made - host.now}s in the future`);
    return;
  }
  const age = host.now > made ? host.now - made : 0n;
  add("freshness", age <= policy.max_age_seconds, `the document is ${age}s old (at most ${policy.max_age_seconds}s accepted)`);
}

/**
 * SPEC §5.8 and §5.9. Only measured values fill the measurements: the provider's own claims
 * are shown in a detail, never used.
 */
function dstack(workload: DstackWorkload, facts: HardwareFacts, measurements: Record<string, string>, add: Add): void {
  if (facts.details.kind !== "tdx") return;
  const mrConfigId = hexEncode(facts.details.mrConfigId);
  let composeHash = "";
  let osImageHash = "";
  let appId = "";
  let replayed: { rtmr3: string; events: DstackEvent[] } | undefined;
  try {
    const events = decodeEventLog(workload.eventLog);
    replayed = { rtmr3: replayRtmr3(events), events };
  } catch (error) {
    if (!(error instanceof EventLogError)) throw error;
    add("rtmr3", false, `event log check failed: ${error.message}`);
    add("compose", false, "no replayable event log, so the compose hash is unbound");
  }
  if (replayed) {
    const { events } = replayed;
    const rtmrOk = replayed.rtmr3 === hexEncode(facts.details.rtmr3);
    add("rtmr3", rtmrOk, "event log replays to the quote's RTMR3");
    const logged = eventValue(events, "compose-hash");
    const computed = workload.appCompose === undefined ? undefined : composeHashOf(workload.appCompose);
    const composeOk = computed !== undefined && computed === logged && mrConfigId === `01${computed.padEnd(94, "0")}`;
    if (rtmrOk) {
      osImageHash = eventValue(events, "os-image-hash") ?? "";
      appId = eventValue(events, "app-id") ?? "";
    }
    const shown = computed === undefined ? "missing" : shortHex(computed);
    const claimed = workload.claimedComposeHash !== undefined && !composeOk ? `; the report claims ${shortHex(workload.claimedComposeHash)}` : "";
    if (rtmrOk && composeOk) composeHash = computed ?? "";
    add("compose", composeOk, `app compose hash ${shown} bound in MRCONFIGID and RTMR3${claimed}`);
  }
  measurements.compose_hash = composeHash;
  measurements.os_image_hash = osImageHash;
  measurements.app_id = appId;
}

function judgeMeasurements(policy: Policy, measured: Record<string, string>): [ok: boolean, detail: string] {
  const wanted = policy.measurements;
  if (wanted === undefined) {
    return [false, 'the request has no measurement policy: give policy.measurements = {"allow": [...]} to accept specific software, or "any" to accept any software on genuine hardware'];
  }
  if (wanted === "any") return [true, "the policy accepts any software: the measurements are reported, not judged"];
  const index = wanted.allow.findIndex((rule) =>
    [...rule].every(([name, value]) => {
      const want = (value.startsWith("0x") ? value.slice(2) : value).replace(/[A-Z]/g, (c) => c.toLowerCase());
      // A rule field never matches an unmeasured (empty or absent) value.
      const have = Object.hasOwn(measured, name) ? measured[name] : undefined;
      return have !== undefined && have !== "" && have === want;
    }),
  );
  return index >= 0 ? [true, `the measurements match allow rule ${index}`] : [false, `the measurements match none of the ${wanted.allow.length} allow rule(s)`];
}

/** Keys in byte order, as the Rust engine's sorted map writes them. */
function sorted(measurements: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of Object.keys(measurements).sort()) out[name] = measurements[name]!;
  return out;
}

async function judge(adapter: Adapter, request: Request, host: Host): Promise<Verdict> {
  const { bundle, expected, workload: claim } = prepare(adapter, request);
  const policy = request.policy;
  const kind = bundle.hardware.kind;
  // Said for every verdict about this hardware, a rejection included: which roots judged it.
  const customAnchors = kind === "tdx" ? intelRoot(host) !== undefined : kind === "sev-snp" ? amdRoots(host).custom : nitroRoots(host).custom;
  const verdict: Verdict = {
    ok: false,
    result: "attestation_rejected",
    provider: request.provider,
    hardware: kind,
    binding: bindingName(bundle.binding),
    trust_anchors: customAnchors ? "custom" : "production",
    checks: [],
    facts: {},
    measurements: {},
    engine: { ...ENGINE },
  };
  let facts: HardwareFacts;
  try {
    facts = await verifyHardware(bundle.hardware, host);
  } catch (error) {
    if (!(error instanceof HardwareError)) throw error;
    if (error.kind !== "rejected") {
      const failure = error.kind === "unavailable" ? VerifyError.unavailable(error.message, error.needs) : VerifyError.malformed(error.message);
      return { ...verdict, result: failure.code, error: errorInfo(failure) };
    }
    // The hardware trust anchor failed: this is the only check, and it is never optional.
    verdict.checks = [{ name: "quote", ok: false, optional: false, detail: `${VENDOR[kind]}: ${error.message}` }];
    return verdict;
  }
  if (facts.customAnchors) verdict.trust_anchors = "custom";

  const checks: Check[] = [];
  const add: Add = (name, ok, detail) => {
    checks.push({ name, ok, optional: !ok && policy.optional_checks.includes(name), detail });
  };
  add("quote", true, quoteDetail(facts));
  tcb(facts, policy, add);
  add("no-debug", !facts.debug, facts.debug ? debugDetail(facts) : "not a debug enclave");
  guestPolicy(facts, policy, add);

  const outcomes = evaluateBinding(bundle.binding, expected, facts);
  if (!outcomes.some(([name]) => BINDING_CHECKS.includes(name))) add("nonce", false, "the evidence is bound to nothing the caller expects and could be a replay");
  for (const [name, ok, detail] of outcomes) add(name, ok, detail);
  const workload = claim && judgeWorkload(claim, outcomes.every(([, ok]) => ok));
  if (workload) {
    if ("digest" in workload) add("workload", true, `the evidence is bound to the pinned workload digest ${shortHex(workload.digest)}`);
    else add("workload", false, workload.why);
  }
  freshness(facts, policy, host, add);

  const measurements = { ...facts.measurements };
  if (bundle.dstack) dstack(bundle.dstack, facts, measurements, add);
  if (bundle.gpu !== undefined) {
    add("gpu", false, bundle.gpu ? "GPU evidence is present, and this offline engine cannot ask NVIDIA's service about it: judge it with an Attestor that can (SPEC §4)" : "no GPU evidence in the report");
  }
  const [measurementsOk, measurementsDetail] = judgeMeasurements(policy, measurements);
  add("measurements", measurementsOk, measurementsDetail);

  const failedChecks = checks.filter((c) => !c.ok && !c.optional).map((c) => c.name);
  verdict.ok = failedChecks.length === 0;
  // SPEC §6: rejected only for the software, decided from the check names.
  verdict.result = failedChecks.length === 0 ? "ok" : failedChecks.every((name) => name === "measurements") ? "measurements_changed" : "attestation_rejected";
  if (workload && "result" in workload && failedChecks.length === 1 && failedChecks[0] === "workload") verdict.result = workload.result;
  if (workload && "digest" in workload && verdict.ok) verdict.workload_digest = workload.digest;
  verdict.checks = checks;
  verdict.facts = facts.facts;
  verdict.measurements = sorted(measurements);
  return verdict;
}

/** Verify a parsed request with the provider adapter its `provider` names. Never throws for bad evidence. */
export async function verifyRequest(request: Request, host: Host): Promise<Verdict> {
  try {
    return await judge(findProvider(request.provider, host), request, host);
  } catch (error) {
    if (!(error instanceof VerifyError)) throw error;
    return failed(request.provider, error);
  }
}

/** What a request's evidence says before anything is verified. Throws VerifyError when it cannot be read. */
export function inspectRequest(request: Request, host: Host): Inspection {
  const adapter = findProvider(request.provider, host);
  const { bundle } = prepare(adapter, request);
  let inspection: HardwareInspection;
  try {
    inspection = inspectHardware(bundle.hardware);
  } catch (error) {
    if (!(error instanceof HardwareError)) throw error;
    if (error.kind === "unavailable") throw VerifyError.unavailable(error.message, error.needs);
    throw VerifyError.malformed(error.message);
  }
  return { provider: request.provider, hardware: bundle.hardware.kind, binding: bindingName(bundle.binding), verified: false, summary: inspection.summary, needs: inspection.needs as Inspection["needs"] };
}

/** Read a call's JSON text with a reader. Undefined, with the reason, when the engine cannot read it. */
function read<T>(text: string, reader: (value: ReturnType<typeof parseJson>) => T): { value: T } | { why: string } {
  try {
    return { value: reader(parseJson(text)) };
  } catch (error) {
    if (error instanceof JsonError || error instanceof Unreadable) return { why: error.message };
    throw error;
  }
}

const unparsed = (why: string): VerifyError => VerifyError.unsupported(`the call does not parse: ${why}`);

export function providersCall(text: string): { providers: ProviderInfo[] } | { error: ErrorInfo } {
  const parsed = read(text === "" ? "{}" : text, hostOnly);
  if ("why" in parsed) return { error: errorInfo(unparsed(parsed.why)) };
  try {
    return { providers: listProviders(parsed.value.host ?? { now: 0n, providers: [] }) };
  } catch (error) {
    if (!(error instanceof VerifyError)) throw error;
    return { error: errorInfo(error) };
  }
}

export function exporterCallJson(text: string): { value: string } | { error: ErrorInfo } {
  const refuse = (why: string): { error: ErrorInfo } => ({ error: errorInfo(VerifyError.unsupported(why)) });
  const parsed = read(text, exporterCall);
  if ("why" in parsed) return refuse(`the call does not parse: ${parsed.why}`);
  const input = parsed.value;
  if (input.hash !== "sha256" && input.hash !== "sha384") return refuse("hash must be sha256 or sha384");
  const secret = hexDecode(input.exporter_master_secret);
  if (!secret) return refuse("exporter_master_secret is not hex");
  const context = hexDecode(input.context);
  if (!context) return refuse("context is not hex");
  if (input.length === 0n || input.length > 255n) return refuse("length must be 1 to 255");
  try {
    return { value: hexEncode(tls13ExporterBytes(input.hash, secret, input.label, context, Number(input.length))) };
  } catch (error) {
    return refuse(error instanceof Error ? error.message : String(error));
  }
}

export function workloadDigestCallJson(text: string): { value: string } | { error: ErrorInfo } {
  const parsed = read(text, workloadDigestCall);
  if ("why" in parsed) return { error: errorInfo(unparsed(parsed.why)) };
  try {
    return { value: workloadDigest(parsed.value.manifest) };
  } catch (error) {
    if (!(error instanceof VerifyError)) throw error;
    return { error: errorInfo(error) };
  }
}

export function version(): VersionInfo {
  return {
    engine: { ...ENGINE },
    hardware: [...HARDWARE_KINDS],
    roots: {
      amd_ark_spki_sha256: AMD_ARK_SPKI_SHA256.map(([product, sha256]) => ({ product, sha256 })),
      nitro_root_der_sha256: [AWS_NITRO_ROOT_DER_SHA256],
      intel: "Intel SGX Root CA, compiled into @phala/dcap-qvl",
    },
  };
}

// Inspect the same JSON we send to Rust, before the non-TPM readers reject the new fields.
// serde also reads structs as positional arrays; account for both representations.
function routeCall(value: Json) {
  const field = (object: Json | undefined, name: string, index: number) =>
    object instanceof Map ? object.get(name) : Array.isArray(object) ? object[index] : undefined;
  const request = field(value, "request", 0);
  const policy = field(request, "policy", 3);
  const evidence = field(request, "evidence", 1);
  if (field(policy, "tpm", 7) !== undefined || field(evidence, "tpm", 6) !== undefined) {
    const provider = field(request, "provider", 0);
    return { delegate: true as const, provider: typeof provider === "string" ? provider : "" };
  }
  return { delegate: false as const, ...readCall(value) };
}

let tpmEngine: ReturnType<typeof import("../../embedded/tpm.js").load> | undefined;

async function callWithTpm(op: "verify" | "inspect", text: string, provider: string): Promise<unknown> {
  try {
    tpmEngine ??= import("../../embedded/tpm.js").then(({ load }) => load());
    const engine = await tpmEngine;
    // No host defaults here: forward the original bytes (including now, anchors, providers,
    // collateral and the entire policy). Use the complete verdict, not a merged set of checks.
    return JSON.parse(engine.callBytes(op, new TextEncoder().encode(text)));
  } catch {
    tpmEngine = undefined;
    const error = VerifyError.unavailable("the embedded WebAssembly engine for TPM verification is unavailable", []);
    return op === "verify" ? failed(provider, error) : { error: errorInfo(error) };
  }
}

/**
 * The JSON interface every surface shares (UNIVERSAL §10): `op` is `verify`, `inspect`,
 * `providers`, `tls13_exporter`, `workload_digest` or `version`, and `text` is the call as JSON text. A call that
 * does not parse is an `unsupported_request` error; for `verify` that is a verdict that is not ok.
 */
export async function callText(op: string, text: string): Promise<unknown> {
  switch (op) {
    case "verify":
    case "inspect": {
      const parsed = read(text, routeCall);
      if ("why" in parsed) return op === "verify" ? failed("", unparsed(parsed.why)) : { error: errorInfo(unparsed(parsed.why)) };
      if (parsed.value.delegate) return callWithTpm(op, text, parsed.value.provider);
      if (op === "verify") return verifyRequest(parsed.value.request, parsed.value.host);
      try {
        return inspectRequest(parsed.value.request, parsed.value.host);
      } catch (error) {
        if (!(error instanceof VerifyError)) throw error;
        return { error: errorInfo(error) };
      }
    }
    case "providers":
      return providersCall(text);
    case "tls13_exporter":
      return exporterCallJson(text);
    case "workload_digest":
      return workloadDigestCallJson(text);
    case "version":
      return version();
    default:
      return { error: errorInfo(VerifyError.unsupported(`unknown operation ${JSON.stringify(op)}`)) };
  }
}
