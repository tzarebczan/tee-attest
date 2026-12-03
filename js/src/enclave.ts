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

export interface EnclaveContext {
  readonly role: Role;
  readonly nonce: string;
  /** Gateway with TLS binding: the host whose TLS key the quote binds. */
  readonly tlsHost?: string;
}

const maybeJson = (value: unknown): unknown => (typeof value === "string" ? JSON.parse(value) : value);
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
  const address = strip0x(raw.signing_address ?? "");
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

  const echoed = (raw.request_nonce ?? raw.nonce ?? "").toLowerCase();
  add("nonce", echoed === nonce && reportData.slice(64, 128) === nonce, "our nonce is in the quote's report data");

  // report_data[0..32]: the signing address, zero padded; or, for a TLS-bound gateway,
  // sha256(address ‖ sha256(TLS SPKI)).
  let tlsSpkiSha256: string | undefined;
  const claimedFp = raw.tls_cert_fingerprint ? strip0x(raw.tls_cert_fingerprint) : undefined;
  const boundToFp = (fp: string) =>
    address.length === 40 && /^[0-9a-f]{64}$/.test(fp) && reportData.slice(0, 64) === toHex(sha256(concat(fromHex(address), fromHex(fp))));
  if (role === "gateway" && (context.tlsHost || claimedFp)) {
    let observed: string | undefined;
    if (context.tlsHost && verifiers.tlsSpki) observed = await verifiers.tlsSpki(context.tlsHost);
    const fp = observed ?? claimedFp ?? "";
    add("signer-binding", boundToFp(fp), `signing address and TLS key ${fp.slice(0, 16)}… bound in report data`);
    // Only asked for when the caller will pin TLS to this key; an E2EE wire does not need it.
    if (context.tlsHost) {
      if (observed) tlsSpkiSha256 = observed;
      add(
        "tls-observed",
        observed !== undefined,
        observed ? `the key ${context.tlsHost} presented to us is the bound one` : "the TLS key could not be observed here (a browser cannot see it)",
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

  let composeHash = strip0x(raw.info?.compose_hash ?? mrConfigId.slice(2, 66));
  let osImageHash = strip0x(raw.info?.os_image_hash ?? "");
  let appId = strip0x(raw.info?.app_id ?? "");
  try {
    const tcbInfo = maybeJson(raw.info?.tcb_info) as { app_compose?: string; event_log?: unknown } | undefined;
    const events = decodeEventLog(raw.event_log ?? tcbInfo?.event_log);
    add("rtmr3", replayRtmr3(events) === toHex(facts.rtMr3), "event log replays to the quote's RTMR3");
    // Values taken from a replayed log are measured; the report's own fields are only claims.
    const logged = eventValue(events, "compose-hash");
    osImageHash = eventValue(events, "os-image-hash") ?? osImageHash;
    appId = eventValue(events, "app-id") ?? appId;
    const computed = tcbInfo?.app_compose ? composeHashOf(tcbInfo.app_compose) : undefined;
    if (computed) composeHash = computed;
    add(
      "compose",
      computed !== undefined && computed === logged && mrConfigId === `01${computed}`.padEnd(96, "0"),
      `app compose hash ${computed?.slice(0, 16) ?? "missing"} bound in MRCONFIGID and RTMR3`,
    );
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
