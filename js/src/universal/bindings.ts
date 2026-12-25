// Layer 2: what ties evidence to the caller and to a workload (UNIVERSAL §5).
//
// Hardware evidence proves which software runs somewhere. A binding proves it is the
// software at the other end of this exchange: the evidence commits to the caller's nonce,
// to the key the caller will use, or to the TLS connection the caller is on. A verdict
// needs at least one binding check, and every one that runs must pass.

import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { concatBytes, equalBytes, hexBounded, hexDecode, hexEncode, shortHex, utf8Bytes } from "./encoding.ts";
import { CHANNEL_V1_DOMAIN } from "./exporter.ts";
import type { HardwareFacts } from "./hardware.ts";
import { type BindingSpec, type Expect, type HashRule, type Part, VerifyError } from "./model.ts";
import type { CheckName } from "./types.ts";
import { isDigest } from "./workload.ts";

/** A check outcome before the policy decides whether a failure is fatal. */
export type Outcome = [name: CheckName, ok: boolean, detail: string];

const EXPECTED_BOUNDS = {
  nonce: [16, 512],
  report_data: [1, 64],
  user_data: [1, 512],
  public_key: [1, 1024],
  tls_exporter: [32, 32],
  tls_spki_sha256: [32, 32],
  workload_digest: [32, 32],
} as const;

type ExpectedName = keyof typeof EXPECTED_BOUNDS;

/** The caller's expectations, decoded and size-checked. */
export type Expected = { [K in ExpectedName]?: Uint8Array };

export function parseExpected(expect: Expect): Expected {
  const out: Expected = {};
  if (expect.workload_digest !== undefined && !isDigest(expect.workload_digest)) throw VerifyError.unsupported("expect.workload_digest must be 64 lowercase hex characters");
  for (const name of Object.keys(EXPECTED_BOUNDS) as ExpectedName[]) {
    const value = expect[name];
    if (value !== undefined) out[name] = hexBounded(`expect.${name}`, value, EXPECTED_BOUNDS[name][0], EXPECTED_BOUNDS[name][1]);
  }
  return out;
}

/** The dstack rule of SPEC §5.4 to §5.7, as NEAR AI and Venice enclaves use it. */
export interface DstackSigner {
  /** 40 lowercase hex characters. */
  address: string;
  /** `04‖x‖y` hex, when the enclave publishes an encryption key. */
  publicKey?: string;
  gateway: boolean;
  /** The nonce the report says it was asked with. */
  echoedNonce: string;
  /** The gateway's claimed TLS key fingerprint. */
  claimedTlsFingerprint?: string;
}

export type Binding = { kind: "raw" } | { kind: "fields" } | { kind: "hashed"; rule: HashRule } | { kind: "dstack-signer"; signer: DstackSigner };

/** `channel/v1`: `SHA-512("tee-attest/channel/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce)`. */
export const channelV1 = (): HashRule => ({
  hash: "sha512",
  parts: [{ utf8: CHANNEL_V1_DOMAIN }, { hex: "00" }, { expect: "tls_exporter" }, { expect: "nonce" }],
});

export const WORKLOAD_V1_DOMAIN = "browser-tee/workload/v1";

/**
 * `workload/v1`: `SHA-512("browser-tee/workload/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce ‖ public_key ‖
 * workload_digest)`, as browser-tee guests compute it. The key is 32 bytes (X25519 or Ed25519).
 */
export const workloadV1 = (): HashRule => ({
  hash: "sha512",
  parts: [{ utf8: WORKLOAD_V1_DOMAIN }, { hex: "00" }, { expect: "tls_exporter" }, { expect: "nonce" }, { expect: "public_key", bytes: 32 }, { expect: "workload_digest" }],
});

const HASHES = ["sha256", "sha384", "sha512", "none"];
const RULE_VALUES = ["nonce", "tls_exporter", "public_key", "workload_digest"];

const samePart = (a: Part, b: Part): boolean =>
  ("utf8" in a && "utf8" in b && a.utf8 === b.utf8) || ("hex" in a && "hex" in b && a.hex === b.hex) || ("expect" in a && "expect" in b && a.expect === b.expect && a.bytes === b.bytes);

const sameRule = (a: HashRule, b: HashRule): boolean => a.hash === b.hash && a.parts.length === b.parts.length && a.parts.every((part, i) => samePart(part, b.parts[i]!));

/** Refuse a rule that binds nothing, or that this engine cannot compute. */
export function validateRule(rule: HashRule): void {
  if (!HASHES.includes(rule.hash)) throw VerifyError.unsupported(`binding hash ${JSON.stringify(rule.hash)} is not one of ${HASHES.join(", ")}`);
  if (rule.parts.length === 0 || rule.parts.length > 8) throw VerifyError.unsupported("a binding rule has 1 to 8 parts");
  let bound = 0;
  let openLengths = 0;
  for (const part of rule.parts) {
    if ("utf8" in part) {
      if (utf8Bytes(part.utf8).length > 128) throw VerifyError.unsupported("a binding rule part is too long or not hex");
    } else if ("hex" in part) {
      if (part.hex.length > 256 || part.hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(part.hex)) throw VerifyError.unsupported("a binding rule part is too long or not hex");
    } else if (RULE_VALUES.includes(part.expect)) {
      // A workload digest says what runs, not who asked: it does not count as bound.
      if (part.expect !== "workload_digest") bound += 1;
      if (part.bytes !== undefined) {
        if (part.bytes === 0 || part.bytes > 1024) throw VerifyError.unsupported("a binding rule part's bytes must be 1 to 1024");
        if (part.expect === "workload_digest" && part.bytes !== 32) throw VerifyError.unsupported("a workload digest is 32 bytes");
      } else if (part.expect !== "tls_exporter" && part.expect !== "workload_digest") openLengths += 1; // Those two are always 32 bytes (§6, §8.3).
    } else throw VerifyError.unsupported(`a binding rule can use nonce, tls_exporter, public_key or workload_digest, not ${JSON.stringify(part.expect)}`);
  }
  if (bound === 0) throw VerifyError.unsupported("a binding rule must use at least one expected value, or it binds nothing");
  // With two open lengths, (nonce, key) and a pair split elsewhere give the same bytes to hash.
  if (openLengths > 1) {
    throw VerifyError.unsupported(
      'a binding rule may leave the length of only one nonce or public_key part open: give "bytes" on the others, or two different pairs of values hash to the same report data',
    );
  }
}

const ruleValue = (expected: Expected, name: string): Uint8Array | undefined => expected[name as "nonce" | "tls_exporter" | "public_key" | "workload_digest"];

/** Resolve a request's choice against what an adapter offers. `offered[0]` is the default. */
export function resolveBinding(spec: BindingSpec | undefined, offered: readonly string[], provider: string): Binding {
  if (spec !== undefined && typeof spec !== "string") {
    if (!offered.includes("rule")) throw VerifyError.unsupported(`${provider} does not take a binding rule given as data`);
    validateRule(spec);
    return { kind: "hashed", rule: spec };
  }
  const name = spec ?? offered[0]!;
  if (!offered.includes(name) || name === "rule") throw VerifyError.unsupported(`${provider} offers the bindings ${offered.join(", ")}, not ${JSON.stringify(name)}`);
  if (name === "raw") return { kind: "raw" };
  if (name === "fields") return { kind: "fields" };
  if (name === "channel/v1") return { kind: "hashed", rule: channelV1() };
  if (name === "workload/v1") return { kind: "hashed", rule: workloadV1() };
  throw VerifyError.unsupported(`unknown binding ${JSON.stringify(name)}`);
}

export function bindingName(binding: Binding): string {
  if (binding.kind === "hashed") return sameRule(binding.rule, channelV1()) ? "channel/v1" : sameRule(binding.rule, workloadV1()) ? "workload/v1" : "rule";
  return binding.kind;
}

/**
 * The expectations this rule reads. Any other one in the request is an error: a value the
 * caller believes is checked must be checked.
 */
function reads(binding: Binding): string[] {
  switch (binding.kind) {
    case "raw":
      return ["report_data"];
    case "fields":
      return ["nonce", "public_key", "user_data"];
    case "hashed":
      return binding.rule.parts.flatMap((part) => ("expect" in part ? [part.expect] : []));
    case "dstack-signer":
      return binding.signer.gateway ? ["nonce", "tls_spki_sha256"] : ["nonce"];
  }
}

/** Whether the evidence commits to a workload digest under this rule: adds the `workload` check. */
export const commitsToWorkload = (binding: Binding): boolean => reads(binding).includes("workload_digest");

export function validateHardware(binding: Binding, hardware: string): void {
  const nitro = hardware === "nitro";
  if (binding.kind === "raw" && nitro) throw VerifyError.unsupported("Nitro documents use the fields binding, not raw");
  if (binding.kind === "fields" && !nitro) throw VerifyError.unsupported("the fields binding is for Nitro documents");
  if (binding.kind === "dstack-signer" && hardware !== "tdx") throw VerifyError.unsupported("the dstack signer binding needs a TDX quote");
}

/** Refuse a rule the hardware cannot carry, and expectations the rule would not check. */
export function validateBinding(binding: Binding, expected: Expected, hardware: string): void {
  validateHardware(binding, hardware);
  const read = reads(binding);
  const unused = (Object.keys(EXPECTED_BOUNDS) as ExpectedName[]).find((name) => expected[name] !== undefined && !read.includes(name));
  if (unused) throw VerifyError.unsupported(`expect.${unused} is not checked by the ${bindingName(binding)} binding of this request; remove it or choose a binding that reads it`);
  if (binding.kind === "hashed") {
    for (const part of binding.rule.parts) {
      if (!("expect" in part) || part.bytes === undefined) continue;
      const value = ruleValue(expected, part.expect);
      if (value && value.length !== part.bytes) throw VerifyError.unsupported(`expect.${part.expect} is ${value.length} bytes and the binding fixes it at ${part.bytes}`);
    }
  }
}

const sameOptional = (have: Uint8Array | undefined, wanted: Uint8Array): boolean => have !== undefined && equalBytes(have, wanted);

/** Run the binding checks against verified facts. */
export function evaluateBinding(binding: Binding, expected: Expected, facts: HardwareFacts): Outcome[] {
  const details = facts.details;
  if (binding.kind === "fields") {
    if (details.kind !== "nitro") return [["nonce", false, "the fields binding is for Nitro documents"]];
    return fields(expected, details.nonce, details.publicKey, details.userData);
  }
  if (binding.kind === "hashed") {
    if (details.kind === "nitro") return hashed(binding.rule, expected, details.userData ?? new Uint8Array(0), false);
    return hashed(binding.rule, expected, facts.reportData, true);
  }
  if (binding.kind === "raw") return raw(expected, facts.reportData);
  return dstackSigner(binding.signer, expected, facts.reportData);
}

function raw(expected: Expected, reportData: Uint8Array): Outcome[] {
  const wanted = expected.report_data;
  if (!wanted) return [["report-data", false, "expect.report_data was not given: the evidence is bound to nothing the caller expects and could be a replay"]];
  if (wanted.every((b) => b === 0)) return [["report-data", false, "expect.report_data is all zero, which is what an unbound report carries: it binds nothing"]];
  const padded = new Uint8Array(Math.max(reportData.length, wanted.length));
  padded.set(wanted);
  const ok = equalBytes(padded, reportData);
  return [["report-data", ok, `the report data ${ok ? "is" : "is not"} the expected value`]];
}

function fields(expected: Expected, nonce: Uint8Array | undefined, publicKey: Uint8Array | undefined, userData: Uint8Array | undefined): Outcome[] {
  const out: Outcome[] = [];
  if (expected.nonce) out.push(["nonce", sameOptional(nonce, expected.nonce), "the document carries our nonce"]);
  if (expected.public_key) out.push(["key-binding", sameOptional(publicKey, expected.public_key), "the document carries the expected public key"]);
  if (expected.user_data) out.push(["report-data", sameOptional(userData, expected.user_data), "the document's user data is the expected value"]);
  if (out.length === 0) {
    out.push(["nonce", false, "none of expect.nonce, expect.public_key and expect.user_data was given: the document is bound to nothing the caller expects and could be a replay"]);
  }
  return out;
}

function hashed(rule: HashRule, expected: Expected, target: Uint8Array, pad: boolean): Outcome[] {
  const names: CheckName[] = [];
  const missing: string[] = [];
  let wrongLength = false;
  const input: Uint8Array[] = [];
  for (const part of rule.parts) {
    if ("utf8" in part) input.push(utf8Bytes(part.utf8));
    else if ("hex" in part) input.push(hexDecode(part.hex) ?? new Uint8Array(0));
    else {
      const name: CheckName = part.expect === "nonce" ? "nonce" : part.expect === "tls_exporter" ? "channel-binding" : "key-binding";
      const value = ruleValue(expected, part.expect);
      // `workload_digest` is judged by the engine's own check, which knows what was pinned.
      if (part.expect !== "workload_digest" && !names.includes(name)) names.push(name);
      if (!value) missing.push(part.expect);
      else if (part.bytes !== undefined && part.bytes !== value.length) wrongLength = true;
      else input.push(value);
    }
  }
  const failAll = (detail: string): Outcome[] => names.map((name) => [name, false, detail]);
  if (missing.length > 0) return failAll(`expect.${missing.join(" and expect.")} was not given, and the binding needs it`);
  if (wrongLength) return failAll("an expected value does not have the length the binding fixes");
  const bytes = concatBytes(...input);
  let value = rule.hash === "sha256" ? sha256(bytes) : rule.hash === "sha384" ? sha384(bytes) : rule.hash === "sha512" ? sha512(bytes) : bytes;
  // Only `hash: "none"` over zero bytes gets here. An unbound report carries exactly this.
  if (value.every((b) => b === 0)) return failAll("the expected report data is all zero, which is what an unbound report carries: it binds nothing");
  if (pad && value.length <= target.length) {
    const padded = new Uint8Array(target.length);
    padded.set(value);
    value = padded;
  }
  const ok = target.length > 0 && equalBytes(value, target);
  const shown = rule.parts.map((part) => ("utf8" in part ? JSON.stringify(part.utf8) : "hex" in part ? `0x${part.hex}` : part.expect));
  const detail = `the report data ${ok ? "is" : "is not"} ${rule.hash}(${shown.join(" ‖ ")})`;
  return names.map((name) => [name, ok, detail]);
}

function dstackSigner(signer: DstackSigner, expected: Expected, reportDataBytes: Uint8Array): Outcome[] {
  const out: Outcome[] = [];
  const reportData = hexEncode(reportDataBytes);
  const first = reportData.length >= 64 ? reportData.slice(0, 64) : "";
  const second = reportData.length >= 128 ? reportData.slice(64, 128) : "";
  if (!expected.nonce) out.push(["nonce", false, "expect.nonce was not given: the quote could be a replay"]);
  else if (expected.nonce.length !== 32) out.push(["nonce", false, "a dstack nonce is 32 bytes"]);
  else {
    const nonce = hexEncode(expected.nonce);
    out.push(["nonce", signer.echoedNonce === nonce && second === nonce, "our nonce is in the quote's report data"]);
  }

  const address = signer.address;
  const boundTo = (fingerprint: string): boolean => {
    const a = hexDecode(address);
    const f = hexDecode(fingerprint);
    if (!a || !f || f.length !== 32) return false;
    return first === hexEncode(sha256(concatBytes(a, f)));
  };
  const observed = expected.tls_spki_sha256 ? hexEncode(expected.tls_spki_sha256) : undefined;
  if (signer.gateway && (observed !== undefined || signer.claimedTlsFingerprint !== undefined)) {
    const fingerprint = observed ?? signer.claimedTlsFingerprint ?? "";
    const bound = boundTo(fingerprint);
    out.push(["signer-binding", bound, `signing address and ${observed !== undefined ? "observed" : "claimed"} TLS key ${shortHex(fingerprint)} bound in report data`]);
    if (observed !== undefined) {
      out.push(["tls-observed", bound, bound ? "the TLS key the caller observed is the bound one" : `the caller observed ${shortHex(observed)}, which the quote does not bind`]);
    }
  } else {
    out.push(["signer-binding", first === address.padEnd(64, "0"), `signing address 0x${address} bound in report data`]);
  }
  if (!signer.gateway) {
    const key = signer.publicKey === undefined ? undefined : hexDecode(signer.publicKey);
    const keyBound = key !== undefined && key.length === 65 && key[0] === 4 && hexEncode(keccak_256(key.subarray(1)).subarray(12)) === address;
    out.push(["key-binding", keyBound, signer.publicKey !== undefined ? "the encryption key is the key behind the bound address" : "the enclave published no encryption key"]);
  }
  return out;
}
