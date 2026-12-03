// Every check on one enclave's evidence. A provider's own "verified: true" is
// never read. Checks are named (stable across languages, see spec/SPEC.md):
//
//   quote           Intel's signature chain on the TDX quote is genuine (DCAP)
//   tcb             the platform's TCB status is one the policy accepts
//   no-debug        the TD is not a debug enclave (its host could read its memory)
//   nonce           the quote commits to the nonce we just made: not a replay
//   signer-binding  the quote commits to the enclave's signing address (gateway: and to its TLS key)
//   key-binding     the key we encrypt to is the key behind that bound address
//   tls-observed    gateway: the TLS key bound is the key we actually saw on the wire
//   rtmr3           the runtime event log replays to the quote's RTMR3
//   compose         the app compose hash is bound in MRCONFIGID and the event log
//   gpu             NVIDIA evidence carries our nonce and passes NRAS (tokens checked against NVIDIA's keys)
//   measurements    the measured software is one the policy accepts (allowlist, pins, or callback)
//
// A policy may mark a check optional; every other check must pass.

import { sha256 } from "@noble/hashes/sha2.js";
import { ethAddress, normalisePublicKey } from "./crypto.ts";
import { composeHashOf, decodeEventLog, eventValue, replayRtmr3 } from "./dstack.ts";
import { concat, fromHex, strip0x, toHex } from "./hex.ts";
import { TeeError } from "./errors.ts";
import type { Verifiers } from "./verifiers.ts";

/** One dstack enclave's evidence, as NEAR AI Cloud, Venice and other dstack providers return it. */
export interface RawReport {
  signing_address: string;
  signing_algo?: string;
  signing_public_key?: string;
  signing_key?: string;
  request_nonce?: string;
  nonce?: string;
  intel_quote: string;
  nvidia_payload?: string | null;
  event_log?: unknown;
  tls_cert_fingerprint?: string;
  info?: {
    app_id?: string;
    compose_hash?: string;
    os_image_hash?: string;
    tcb_info?: unknown;
  };
  [extra: string]: unknown;
}

export type Role = "model" | "gateway";

export type CheckName =
  | "quote"
  | "tcb"
  | "no-debug"
  | "nonce"
  | "signer-binding"
  | "key-binding"
  | "tls-observed"
  | "rtmr3"
  | "compose"
  | "gpu"
  | "measurements";

export interface Check {
  readonly name: CheckName;
  readonly ok: boolean;
  /** A failed check the policy marked optional: reported, not fatal. */
  readonly optional?: boolean;
  readonly detail: string;
}

export interface Measurements {
  readonly mrTd: string;
  readonly composeHash: string;
  readonly osImageHash: string;
  readonly appId: string;
}

export interface VerifiedEnclave {
  readonly role: Role;
  readonly signingAddress: string;
  /** Uncompressed secp256k1 key (04‖x‖y hex): the encryption target. Null when the enclave does not publish one. */
  readonly signingPublicKey: string | null;
  /** Gateway only: SHA-256 of the TLS SPKI found bound in the quote. */
  readonly tlsSpkiSha256?: string;
  readonly tcbStatus: string;
  readonly advisoryIds: readonly string[];
  readonly measurements: Measurements;
  readonly checks: readonly Check[];
  readonly ok: boolean;
}

export interface Policy {
  /** Intel TCB statuses accepted. Default `["UpToDate"]`. */
  readonly allowedTcbStatuses: readonly string[];
  /** Require NVIDIA GPU evidence on model enclaves. Default true. */
  readonly requireGpu: boolean;
  /** Checks that may fail without rejecting the enclave (reported either way). Default none. */
  readonly optionalChecks: readonly CheckName[];
}

export const DEFAULT_POLICY: Policy = { allowedTcbStatuses: ["UpToDate"], requireGpu: true, optionalChecks: [] };

/** The only checks a policy may mark optional (SPEC §5). The rest are the trust anchors. */
export const OPTIONAL_ALLOWED: readonly CheckName[] = ["tcb", "rtmr3", "compose", "gpu"];

/** Refuse a policy that would let a trust anchor fail. */
export function validatePolicy(policy: Policy): Policy {
  for (const name of policy.optionalChecks)
    if (!OPTIONAL_ALLOWED.includes(name))
      throw new TeeError("unsupported_request", `the ${name} check cannot be optional (only ${OPTIONAL_ALLOWED.join(", ")} may be)`);
  if (!Array.isArray(policy.allowedTcbStatuses) || policy.allowedTcbStatuses.length === 0)
    throw new TeeError("unsupported_request", "allowedTcbStatuses must list at least one status");
  return policy;
}

export interface EnclaveContext {
  readonly role: Role;
  readonly nonce: string;
  /** Gateway with TLS binding: the host whose TLS key the quote binds. */
  readonly tlsHost?: string;
}

const maybeJson = (value: unknown): unknown => (typeof value === "string" ? JSON.parse(value) : value);
const HEX64 = /^[0-9a-f]{64}$/;
const shortHex = (value: string) => (/^[0-9a-f]*$/.test(value) ? `${value.slice(0, 16)}…` : "(not hex)");

/** Why a report cannot be judged at all (SPEC §3 shape rules), or undefined. */
function malformed(raw: RawReport): string | undefined {
  if (typeof raw !== "object" || raw === null) return "the report is not an object";
  if (typeof raw.signing_address !== "string" || !/^(0x)?[0-9a-fA-F]{40}$/.test(raw.signing_address)) return "signing_address is missing or not an address";
  if (typeof raw.intel_quote !== "string" || raw.intel_quote === "") return "intel_quote is missing";
  if (raw.nvidia_payload !== undefined && raw.nvidia_payload !== null && typeof raw.nvidia_payload !== "string") return "nvidia_payload is not JSON text";
  const key = raw.signing_public_key ?? raw.signing_key;
  if (key !== undefined && key !== null && typeof key !== "string") return "signing_public_key is not a string";
  const echoed = raw.request_nonce ?? raw.nonce;
  if (typeof echoed !== "string") return "the report does not echo a nonce";
  if (raw.tls_cert_fingerprint !== undefined && typeof raw.tls_cert_fingerprint !== "string") return "tls_cert_fingerprint is not a string";
  return undefined;
}
const EMPTY: Measurements = { mrTd: "", composeHash: "", osImageHash: "", appId: "" };

/** Run every check. Never throws for a bad enclave (it returns the failed checks); throws only `verifier_unavailable`. */
export async function verifyEnclave(
  raw: RawReport,
  context: EnclaveContext,
  verifiers: Verifiers,
  policy: Policy = DEFAULT_POLICY,
): Promise<VerifiedEnclave> {
  const checks: Check[] = [];
  const add = (name: CheckName, ok: boolean, detail: string) =>
    checks.push({ name, ok, detail, ...(!ok && policy.optionalChecks.includes(name) ? { optional: true } : {}) });
  const { role, nonce } = context;
  const bad = malformed(raw);
  if (bad) {
    checks.push({ name: "quote", ok: false, detail: `evidence_malformed: ${bad}` });
    return {
      role,
      signingAddress: typeof raw?.signing_address === "string" ? raw.signing_address : "0x?",
      signingPublicKey: null,
      tcbStatus: "unverified",
      advisoryIds: [],
      measurements: EMPTY,
      checks,
      ok: false,
    };
  }
  const address = strip0x(raw.signing_address).toLowerCase();
  const publicKey = normalisePublicKey(raw.signing_public_key ?? raw.signing_key);
  const base = { role, signingAddress: `0x${address}`, signingPublicKey: publicKey };
  const finish = (rest: Omit<VerifiedEnclave, keyof typeof base | "checks" | "ok">): VerifiedEnclave => ({
    ...base,
    ...rest,
    checks,
    ok: checks.every((check) => check.ok || check.optional === true),
  });

  let facts: Awaited<ReturnType<Verifiers["tdxQuote"]>>;
  try {
    facts = await verifiers.tdxQuote(raw.intel_quote);
  } catch (error) {
    if ((error as { code?: string })?.code === "verifier_unavailable") throw error;
    add("quote", false, `Intel's check of the quote failed: ${(error as Error).message}`);
    return finish({ tcbStatus: "unverified", advisoryIds: [], measurements: EMPTY });
  }
  const reportData = toHex(facts.reportData);
  const mrConfigId = toHex(facts.mrConfigId);
  add("quote", true, "Intel DCAP signature chain verified");
  add(
    "tcb",
    policy.allowedTcbStatuses.includes(facts.tcbStatus),
    `TCB status ${facts.tcbStatus}${facts.advisoryIds.length ? `, advisories ${facts.advisoryIds.join(",")}` : ""}`,
  );
  add("no-debug", !facts.debugEnabled, facts.debugEnabled ? "a DEBUG enclave" : "debug bit clear");

  const echoed = String(raw.request_nonce ?? raw.nonce).toLowerCase();
  add("nonce", echoed === nonce && reportData.slice(64, 128) === nonce, "our nonce is in the quote's report data");

  // report_data[0..32]: the signing address, zero padded; or, for a TLS-bound gateway,
  // sha256(address ‖ sha256(TLS SPKI)).
  let tlsSpkiSha256: string | undefined;
  const claimedFp = raw.tls_cert_fingerprint ? strip0x(raw.tls_cert_fingerprint).toLowerCase() : undefined;
  const boundToFp = (fp: string) => HEX64.test(fp) && reportData.slice(0, 64) === toHex(sha256(concat(fromHex(address), fromHex(fp))));
  if (role === "gateway" && (context.tlsHost || claimedFp)) {
    let observed: string | undefined;
    if (context.tlsHost && verifiers.tlsSpki) observed = (await verifiers.tlsSpki(context.tlsHost)).toLowerCase();
    const fp = observed ?? claimedFp ?? "";
    const bound = boundToFp(fp);
    add("signer-binding", bound, `signing address and ${observed ? "observed" : "claimed"} TLS key ${shortHex(fp)} bound in report data`);
    // Only asked for when the caller will pin TLS to this key; an E2EE wire does not need it.
    if (context.tlsHost) {
      // Observed is not enough: the key we saw must be the one the quote commits to. Only then is it a pin.
      const good = observed !== undefined && bound;
      if (good) tlsSpkiSha256 = observed;
      add(
        "tls-observed",
        good,
        observed === undefined
          ? "the TLS key could not be observed here (a browser cannot see it)"
          : good
            ? `the key ${context.tlsHost} presented to us is the bound one`
            : `${context.tlsHost} presented ${shortHex(observed)}, which the quote does not bind`,
      );
    }
  } else {
    add("signer-binding", address.length === 40 && reportData.slice(0, 64) === address.padEnd(64, "0"), `signing address 0x${address} bound in report data`);
  }
  if (role === "model") {
    let keyBound = false;
    try {
      keyBound = publicKey !== null && strip0x(ethAddress(fromHex(publicKey))) === address;
    } catch {
      keyBound = false;
    }
    add("key-binding", keyBound, publicKey ? "the encryption key is the key behind the bound address" : "the enclave published no encryption key");
  }

  // Only measured values fill measurements (SPEC §5): the report's info.* fields are claims,
  // shown in details, never used for policy or pins.
  let composeHash = "";
  let osImageHash = "";
  let appId = "";
  try {
    const tcbInfo = maybeJson(raw.info?.tcb_info) as { app_compose?: unknown; event_log?: unknown } | undefined;
    const events = decodeEventLog(raw.event_log ?? tcbInfo?.event_log);
    const replayed = replayRtmr3(events) === toHex(facts.rtMr3);
    add("rtmr3", replayed, "event log replays to the quote's RTMR3");
    const logged = eventValue(events, "compose-hash");
    if (replayed) {
      osImageHash = eventValue(events, "os-image-hash") ?? "";
      appId = eventValue(events, "app-id") ?? "";
    }
    const computed = typeof tcbInfo?.app_compose === "string" ? composeHashOf(tcbInfo.app_compose) : undefined;
    const composeOk = computed !== undefined && computed === logged && mrConfigId === `01${computed}`.padEnd(96, "0");
    if (replayed && composeOk) composeHash = computed;
    const claim = typeof raw.info?.compose_hash === "string" ? `; the report claims ${shortHex(strip0x(raw.info.compose_hash).toLowerCase())}` : "";
    add("compose", composeOk, `app compose hash ${computed ? shortHex(computed) : "missing"} bound in MRCONFIGID and RTMR3${composeOk ? "" : claim}`);
  } catch (error) {
    add("rtmr3", false, `event log check failed: ${(error as Error).message}`);
    add("compose", false, "no replayable event log, so the compose hash is unbound");
  }

  if (role === "model" && (policy.requireGpu || raw.nvidia_payload)) {
    if (!raw.nvidia_payload) add("gpu", false, "no GPU evidence in the report");
    else {
      const verdict = await verifiers.gpuEvidence(raw.nvidia_payload, nonce);
      add("gpu", verdict.pass, verdict.detail);
    }
  }

  return finish({
    ...(tlsSpkiSha256 ? { tlsSpkiSha256 } : {}),
    tcbStatus: facts.tcbStatus,
    advisoryIds: facts.advisoryIds,
    measurements: { mrTd: toHex(facts.mrTd), composeHash, osImageHash, appId },
  });
}
