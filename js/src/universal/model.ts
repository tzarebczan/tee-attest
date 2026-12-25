// The request and the verdict (UNIVERSAL §3, §8), read the way the Rust engine reads them.
//
// A call is read from its JSON text. Unknown fields are refused, so a misspelt option is an
// error and never a silently weaker check. A field of the wrong type, a number that is not a
// whole number in range, or a missing required field makes the whole call unreadable.

import { type Json, Num, repeatedKeys } from "./json.ts";
import type { CheckName, ErrorCode } from "./types.ts";

export class VerifyError extends Error {
  readonly code: ErrorCode;
  readonly needs: unknown[];
  constructor(code: ErrorCode, message: string, needs: unknown[] = []) {
    super(message);
    this.code = code;
    this.needs = needs;
  }
  static malformed(message: string): VerifyError {
    return new VerifyError("evidence_malformed", message);
  }
  static unsupported(message: string): VerifyError {
    return new VerifyError("unsupported_request", message);
  }
  static unavailable(message: string, needs: unknown[]): VerifyError {
    return new VerifyError("verifier_unavailable", message, needs);
  }
  toJSON(): { code: ErrorCode; message: string; needs?: unknown[] } {
    return { code: this.code, message: this.message, ...(this.needs.length > 0 ? { needs: this.needs } : {}) };
  }
}

export const CHECK_NAMES: readonly CheckName[] = [
  "quote", "tcb", "no-debug", "guest-policy", "nonce", "report-data", "channel-binding", "signer-binding", "key-binding",
  "tls-observed", "workload", "freshness", "rtmr3", "compose", "gpu", "measurements", "tpm",
];

/** The only checks a policy may mark optional (SPEC §5). The others are the trust anchors. */
export const OPTIONAL_ALLOWED: readonly CheckName[] = ["tcb", "rtmr3", "compose", "gpu"];

/** The checks that tie evidence to the caller. At least one must run and all that run must pass. */
export const BINDING_CHECKS: readonly CheckName[] = ["nonce", "report-data", "channel-binding", "signer-binding", "key-binding"];

export interface Expect {
  nonce?: string;
  report_data?: string;
  user_data?: string;
  public_key?: string;
  tls_exporter?: string;
  tls_spki_sha256?: string;
  workload_digest?: string;
}

export type Part = { utf8: string } | { hex: string } | { expect: string; bytes?: number };
export interface HashRule {
  hash: string;
  parts: Part[];
}
export type BindingSpec = string | HashRule;

export interface SnpTcb {
  bootloader: number;
  tee: number;
  snp: number;
  microcode: number;
  fmc?: number;
}

export interface SnpPolicy {
  min_tcb?: SnpTcb;
  allow_migration_agent: boolean;
  require_single_socket: boolean;
  min_guest_svn: number;
  max_vmpl?: number;
  allowed_products?: string[];
  allowed_signers?: string[];
}

export interface TdxPolicy {
  min_tcb_evaluation_data_number?: number;
  allow_zero_rtmr2_uki: boolean;
}

export type MeasurementPolicy = "any" | { allow: Map<string, string>[] };

export interface WorkloadLayer {
  name: string;
  sha256: string;
  bytes?: bigint;
}

export interface WorkloadManifest {
  schema: string;
  baseDigest: string;
  layers: WorkloadLayer[];
  profileDigest?: string;
}

export interface Policy {
  allowed_tcb_statuses: string[];
  optional_checks: CheckName[];
  measurements?: MeasurementPolicy;
  require_gpu: boolean;
  max_age_seconds?: bigint;
  snp: SnpPolicy;
  tdx: TdxPolicy;
  workload_manifest?: WorkloadManifest;
}

export interface Collateral {
  tdx?: Json;
  snp_certs: string[];
}

export interface Request {
  provider: string;
  evidence: Json;
  expect: Expect;
  policy: Policy;
  binding?: BindingSpec;
  collateral?: Collateral;
}

export interface ProviderDescriptor {
  id: string;
  title: string;
  hardware: string[];
  binding: BindingSpec;
  dstack: boolean;
  gaps: string[];
}

export interface CustomAnchors {
  amd_ark_spki_sha256?: string[];
  nitro_root_der_sha256?: string[];
  intel_root_ca_der?: string;
}

export interface Host {
  now: bigint;
  anchors?: CustomAnchors;
  providers: ProviderDescriptor[];
}

// ---------- readers ----------

/** The value is not what the engine reads at this place. */
export class Unreadable extends Error {}

export type Reader<T> = (value: Json) => T;

const U8 = 255n;
const U32 = 0xffff_ffffn;
const U64 = (1n << 64n) - 1n;

export const string: Reader<string> = (value) => {
  if (typeof value !== "string") throw new Unreadable("expected a string");
  return value;
};

export const boolean: Reader<boolean> = (value) => {
  if (typeof value !== "boolean") throw new Unreadable("expected true or false");
  return value;
};

const unsigned =
  (max: bigint): Reader<bigint> =>
  (value) => {
    if (!(value instanceof Num) || value.int === null || value.int < 0n || value.int > max) throw new Unreadable(`expected a whole number from 0 to ${max}`);
    return value.int;
  };

export const u64 = unsigned(U64);
const small =
  (max: bigint): Reader<number> =>
  (value) =>
    Number(unsigned(max)(value));
export const u8 = small(U8);
export const u32 = small(U32);

export const list =
  <T>(item: Reader<T>): Reader<T[]> =>
  (value) => {
    if (!Array.isArray(value)) throw new Unreadable("expected a list");
    return value.map(item);
  };

/** A value that may be null. */
export const optional =
  <T>(inner: Reader<T>): Reader<T | undefined> =>
  (value) =>
    value === null ? undefined : inner(value);

export const anyValue: Reader<Json> = (value) => value;

type Field<T> = { read: Reader<T>; fallback?: () => T };
type Fields<T> = { [K in keyof T]-?: Field<T[K]> };

const required = <T>(read: Reader<T>): Field<T> => ({ read });
const withDefault = <T>(read: Reader<T>, fallback: () => T): Field<T> => ({ read, fallback });
/** A field of the host's part of a call: it may be left out or null. */
const maybe = <T>(read: Reader<T>): Field<T | undefined> => ({ read: optional(read), fallback: () => undefined });
/**
 * A field of the request that may be left out, and only left out. A null there is refused: it
 * would read as "no limit" where the caller may have meant to write one.
 */
const present = <T>(read: Reader<T>): Field<T | undefined> => ({ read, fallback: () => undefined });

/** How a shape is read where the Rust reader's rules differ from place to place. */
export interface StructOptions {
  /** Refuse a field this shape does not have. */
  denyUnknown?: boolean;
  /** Also take a list with the fields in order. */
  asList?: boolean;
  /**
   * Refuse a field given twice. False only for a shape read out of free-form JSON (the
   * evidence, the TDX collateral), where the last of two values has already won.
   */
  denyRepeated?: boolean;
}

/**
 * An object with exactly these fields. The Rust reader also takes a list with the fields in
 * order, so this one does too: what one engine reads, the other must read the same.
 */
export function struct<T>(fields: Fields<T>, { denyUnknown = true, asList = true, denyRepeated = true }: StructOptions = {}): Reader<T> {
  const names = Object.keys(fields) as (keyof T & string)[];
  return (value) => {
    const out: Partial<T> = {};
    const missing = (name: keyof T & string): T[keyof T & string] => {
      const fallback = fields[name].fallback;
      if (!fallback) throw new Unreadable(`missing field ${name}`);
      return fallback();
    };
    if (value instanceof Map) {
      if (denyUnknown) for (const key of value.keys()) if (!names.includes(key as keyof T & string)) throw new Unreadable(`unknown field ${JSON.stringify(key)}`);
      if (denyRepeated) for (const key of repeatedKeys(value) ?? []) throw new Unreadable(`duplicate field ${JSON.stringify(key)}`);
      for (const name of names) {
        const given = value.get(name);
        out[name] = given === undefined ? missing(name) : fields[name].read(given);
      }
    } else if (asList && Array.isArray(value)) {
      if (value.length > names.length) throw new Unreadable("too many values");
      names.forEach((name, i) => {
        const given = value[i];
        out[name] = given === undefined ? missing(name) : fields[name].read(given);
      });
    } else throw new Unreadable("expected an object");
    for (const name of names) if (out[name] === undefined) delete out[name];
    return out as T;
  };
}

/** The first shape that reads. */
function oneOf<T>(...shapes: Reader<T>[]): Reader<T> {
  return (value) => {
    for (const shape of shapes) {
      try {
        return shape(value);
      } catch (error) {
        if (!(error instanceof Unreadable)) throw error;
      }
    }
    throw new Unreadable("the value matches none of the accepted shapes");
  };
}

const checkName: Reader<CheckName> = (value) => {
  let name: Json = value;
  if (value instanceof Map && value.size === 1) {
    const [[key, unit]] = [...value] as [[string, Json]];
    if (unit !== null || repeatedKeys(value)) throw new Unreadable("expected a check name");
    name = key;
  }
  if (typeof name !== "string" || !CHECK_NAMES.includes(name as CheckName)) throw new Unreadable("expected a check name");
  return name as CheckName;
};

// One of several shapes told apart by their fields: the Rust reader takes these as objects only.
const part: Reader<Part> = oneOf<Part>(
  struct<{ utf8: string }>({ utf8: required(string) }, { asList: false }),
  struct<{ hex: string }>({ hex: required(string) }, { asList: false }),
  struct<{ expect: string; bytes?: number }>({ expect: required(string), bytes: present(u32) }, { asList: false }),
);

const hashRule = struct<HashRule>({ hash: required(string), parts: required(list(part)) });

export const bindingSpec: Reader<BindingSpec> = oneOf<BindingSpec>(string, hashRule);

const expect = struct<Expect>({
  nonce: present(string),
  report_data: present(string),
  user_data: present(string),
  public_key: present(string),
  tls_exporter: present(string),
  tls_spki_sha256: present(string),
  workload_digest: present(string),
});

const snpTcb = struct<SnpTcb>({
  bootloader: withDefault(u8, () => 0),
  tee: withDefault(u8, () => 0),
  snp: withDefault(u8, () => 0),
  microcode: withDefault(u8, () => 0),
  fmc: present(u8),
});

const snpPolicy = struct<SnpPolicy>({
  min_tcb: present(snpTcb),
  allow_migration_agent: withDefault(boolean, () => false),
  require_single_socket: withDefault(boolean, () => false),
  min_guest_svn: withDefault(u32, () => 0),
  max_vmpl: present(u32),
  allowed_products: present(list(string)),
  allowed_signers: present(list(string)),
});

const tdxPolicy = struct<TdxPolicy>({
  min_tcb_evaluation_data_number: present(u32),
  allow_zero_rtmr2_uki: withDefault(boolean, () => false),
});

const measurementRule: Reader<Map<string, string>> = (value) => {
  if (!(value instanceof Map)) throw new Unreadable("a measurement rule is an object");
  const rule = new Map<string, string>();
  for (const name of [...value.keys()].sort()) rule.set(name, string(value.get(name)!));
  return rule;
};

const measurementPolicy: Reader<MeasurementPolicy> = (value) => {
  if (value === "any") return "any";
  if (value instanceof Map && value.size === 1 && value.has("allow")) return { allow: list(measurementRule)(value.get("allow")!) };
  throw new Unreadable('measurements must be "any" or {"allow": [...]}');
};

const defaultSnpPolicy = (): SnpPolicy => ({ allow_migration_agent: false, require_single_socket: false, min_guest_svn: 0 });
const defaultPolicy = (): Policy => ({ allowed_tcb_statuses: ["UpToDate"], optional_checks: [], require_gpu: true, snp: defaultSnpPolicy(), tdx: { allow_zero_rtmr2_uki: false } });

const workloadLayer = struct<WorkloadLayer>({ name: required(string), sha256: required(string), bytes: present(u64) });

export const workloadManifest = struct<WorkloadManifest>({
  schema: required(string),
  baseDigest: required(string),
  layers: required(list(workloadLayer)),
  profileDigest: present(string),
});

export const workloadDigestCall = struct<{ manifest: WorkloadManifest }>({ manifest: required(workloadManifest) });

const policy = struct<Policy>({
  allowed_tcb_statuses: withDefault(list(string), () => ["UpToDate"]),
  optional_checks: withDefault(list(checkName), () => []),
  measurements: present(measurementPolicy),
  require_gpu: withDefault(boolean, () => true),
  max_age_seconds: present(u64),
  snp: withDefault(snpPolicy, defaultSnpPolicy),
  tdx: withDefault(tdxPolicy, () => ({ allow_zero_rtmr2_uki: false })),
  workload_manifest: present(workloadManifest),
});

const collateral = struct<Collateral>({
  // A null here is a value: collateral that is not an object, which the TDX verifier refuses.
  tdx: present(anyValue),
  snp_certs: withDefault(list(string), () => []),
});

export const request = struct<Request>({
  provider: required(string),
  evidence: required(anyValue),
  expect: withDefault(expect, () => ({})),
  policy: withDefault(policy, defaultPolicy),
  binding: present(bindingSpec),
  collateral: present(collateral),
});

const providerDescriptor = struct<ProviderDescriptor>({
  id: required(string),
  title: withDefault(string, () => ""),
  hardware: required(list(string)),
  binding: required(bindingSpec),
  dstack: withDefault(boolean, () => false),
  gaps: withDefault(list(string), () => []),
});

const customAnchors = struct<CustomAnchors>({
  amd_ark_spki_sha256: maybe(list(string)),
  nitro_root_der_sha256: maybe(list(string)),
  intel_root_ca_der: maybe(string),
});

export const host = struct<Host>({
  now: required(u64),
  anchors: maybe(customAnchors),
  providers: withDefault(list(providerDescriptor), () => []),
});

export const call = struct<{ request: Request; host: Host }>({ request: required(request), host: required(host) });

export const hostOnly = struct<{ host: Host | undefined }>({ host: maybe(host) });

export interface ExporterCall {
  hash: string;
  exporter_master_secret: string;
  label: string;
  context: string;
  length: bigint;
}

export const exporterCall = struct<ExporterCall>({
  hash: required(string),
  exporter_master_secret: required(string),
  label: required(string),
  context: withDefault(string, () => ""),
  length: required(u64),
});

export { required, withDefault, maybe, present };

// ---------- policy ----------

/** Every name a measurement rule may use, over all hardware kinds. */
export const MEASUREMENT_NAMES: readonly string[] = [
  "mr_td", "mr_config_id", "mr_owner", "mr_owner_config", "mr_seam", "rtmr0", "rtmr1", "rtmr2", "rtmr3",
  "compose_hash", "os_image_hash", "app_id", "measurement", "host_data", "id_key_digest", "author_key_digest", "family_id", "image_id",
  ...Array.from({ length: 32 }, (_, i) => `pcr${i}`),
];

/**
 * Values that identify a workload only beside the measurements that make them trustworthy.
 * A rule that names one of `names` must also name all of `all` and, when `any` is not empty,
 * one of `any`: alone, the value is whatever the host or an unpinned guest kernel wrote.
 */
const DEPENDENT_MEASUREMENTS: readonly { names: string[]; all: string[]; any: string[]; why: string }[] = [
  {
    names: ["compose_hash", "os_image_hash", "app_id", "mr_config_id", "mr_owner", "mr_owner_config"],
    all: ["mr_td", "rtmr0", "rtmr1", "rtmr2"],
    any: [],
    why: "it is written by the guest's kernel or set by the host, so it identifies a workload only in a guest whose firmware, kernel and initrd are pinned in the same rule: add mr_td, rtmr0, rtmr1 and rtmr2",
  },
  {
    names: ["host_data", "family_id", "image_id"],
    all: [],
    any: ["measurement", "id_key_digest", "author_key_digest"],
    why: "it is set by the host or by whoever signed the ID block, so it identifies a workload only beside the launch measurement or the signing key: add measurement, id_key_digest or author_key_digest to the same rule",
  },
];

/**
 * What a rule must pin before a workload digest means anything, per hardware kind: `all` of the
 * names, or `any` one.
 */
const GUEST_PINS: readonly { hardware: string; all: string[]; any: string[] }[] = [
  { hardware: "tdx", all: ["mr_td", "rtmr0", "rtmr1", "rtmr2"], any: [] },
  { hardware: "sev-snp", all: [], any: ["measurement", "id_key_digest", "author_key_digest"] },
  { hardware: "nitro", all: [], any: ["pcr0", "pcr8"] },
];

function pinsGuest({ hardware, all, any }: (typeof GUEST_PINS)[number], rule: Map<string, string>, allowZeroRtmr2Uki: boolean): boolean {
  // All zero is what the hardware reports for something that is not there (no ID block, no
  // signing certificate, nothing measured): it is shared by every guest without one.
  // Exception (explicit opt-in only): on a UKI TDX boot, `rtmr1` measures the entire PE
  // binary (kernel + initrd + embedded cmdline) and `rtmr2` is genuinely all zero.
  const identifies = (name: string): boolean => {
    const raw = rule.get(name);
    if (raw === undefined) return false;
    const hex = raw.replace(/^0x/, "");
    if (allowZeroRtmr2Uki && hardware === "tdx" && name === "rtmr2") return /^[a-fA-F0-9]{96}$/.test(hex);
    return /[^0]/.test(hex);
  };
  return all.every(identifies) && (any.length === 0 || any.some(identifies));
}

/**
 * Refuse a measurement policy under which a workload digest would be the guest's word only: the
 * guest writes the digest itself. With no policy at all the `measurements` check fails.
 *
 * Every rule must pin a guest, and at least one a guest of this `hardware`. A rule for other
 * hardware may stand beside it (one policy for several clouds): it names a measurement this
 * hardware does not have, so it never matches here.
 */
export function requirePinnedGuest({ measurements, tdx }: Policy, hardware: string): void {
  if (measurements === undefined) return;
  const allowZeroRtmr2Uki = Boolean(tdx?.allow_zero_rtmr2_uki);
  if (
    measurements !== "any" &&
    measurements.allow.every((rule) => GUEST_PINS.some((pin) => pinsGuest(pin, rule, allowZeroRtmr2Uki))) &&
    measurements.allow.some((rule) => GUEST_PINS.some((pin) => pin.hardware === hardware && pinsGuest(pin, rule, allowZeroRtmr2Uki)))
  )
    return;
  throw VerifyError.unsupported(
    "a workload digest is written by the guest, so it identifies a workload only in a guest that is pinned: every measurements.allow rule must name mr_td, rtmr0, rtmr1 and rtmr2 (TDX; all-zero rtmr2 requires policy.tdx.allow_zero_rtmr2_uki: true and an explicit rtmr2 pin), measurement, id_key_digest or author_key_digest (SEV-SNP), or pcr0 or pcr8 (Nitro), with values that are not all zero (all zero means absent), and at least one rule must do so for the hardware of this evidence",
  );
}

/** Refuse a policy that would let a trust anchor fail, or that cannot mean anything. */
export function validatePolicy(p: Policy): void {
  const notOptional = p.optional_checks.find((name) => !OPTIONAL_ALLOWED.includes(name));
  if (notOptional) throw VerifyError.unsupported(`the ${notOptional} check cannot be optional (only tcb, rtmr3, compose and gpu may be)`);
  if (p.allowed_tcb_statuses.length === 0) throw VerifyError.unsupported("allowed_tcb_statuses must list at least one status");
  if (p.measurements !== undefined && p.measurements !== "any") {
    const rules = p.measurements.allow;
    if (rules.length === 0) throw VerifyError.unsupported("measurements.allow must list at least one rule");
    for (const rule of rules) {
      if (rule.size === 0) throw VerifyError.unsupported("a measurement rule with no fields would match anything");
      for (const [name, value] of rule) {
        if (!MEASUREMENT_NAMES.includes(name)) throw VerifyError.unsupported(`${name} is not a measurement`);
        const hex = value.startsWith("0x") ? value.slice(2) : value;
        if (hex === "" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) throw VerifyError.unsupported(`the ${name} rule value is not hex`);
      }
      for (const dependent of DEPENDENT_MEASUREMENTS) {
        const name = dependent.names.find((n) => rule.has(n));
        if (name === undefined) continue;
        const pinned = dependent.all.every((other) => rule.has(other)) && (dependent.any.length === 0 || dependent.any.some((other) => rule.has(other)));
        if (!pinned) throw VerifyError.unsupported(`a measurement rule names ${name} alone: ${dependent.why}`);
      }
    }
  }
  const lists: [string[] | undefined, string[]][] = [
    [p.snp.allowed_products, ["Milan", "Genoa", "Turin"]],
    [p.snp.allowed_signers, ["vcek", "vlek"]],
  ];
  for (const [given, allowed] of lists) {
    if (given && (given.length === 0 || given.some((v) => !allowed.includes(v)))) throw VerifyError.unsupported(`the list must name some of ${allowed.join(", ")}`);
  }
}
