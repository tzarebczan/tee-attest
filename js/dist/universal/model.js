// The request and the verdict (UNIVERSAL §3, §8), read the way the Rust engine reads them.
//
// A call is read from its JSON text. Unknown fields are refused, so a misspelt option is an
// error and never a silently weaker check. A field of the wrong type, a number that is not a
// whole number in range, or a missing required field makes the whole call unreadable.
import { Num, repeatedKeys } from "./json.js";
export class VerifyError extends Error {
    code;
    needs;
    constructor(code, message, needs = []) {
        super(message);
        this.code = code;
        this.needs = needs;
    }
    static malformed(message) {
        return new VerifyError("evidence_malformed", message);
    }
    static unsupported(message) {
        return new VerifyError("unsupported_request", message);
    }
    static unavailable(message, needs) {
        return new VerifyError("verifier_unavailable", message, needs);
    }
    toJSON() {
        return { code: this.code, message: this.message, ...(this.needs.length > 0 ? { needs: this.needs } : {}) };
    }
}
export const CHECK_NAMES = [
    "quote", "tcb", "no-debug", "guest-policy", "nonce", "report-data", "channel-binding", "signer-binding", "key-binding",
    "tls-observed", "workload", "freshness", "rtmr3", "compose", "gpu", "measurements", "tpm",
];
/** The only checks a policy may mark optional (SPEC §5). The others are the trust anchors. */
export const OPTIONAL_ALLOWED = ["tcb", "rtmr3", "compose", "gpu"];
/** The checks that tie evidence to the caller. At least one must run and all that run must pass. */
export const BINDING_CHECKS = ["nonce", "report-data", "channel-binding", "signer-binding", "key-binding"];
// ---------- readers ----------
/** The value is not what the engine reads at this place. */
export class Unreadable extends Error {
}
const U8 = 255n;
const U32 = 0xffffffffn;
const U64 = (1n << 64n) - 1n;
export const string = (value) => {
    if (typeof value !== "string")
        throw new Unreadable("expected a string");
    return value;
};
export const boolean = (value) => {
    if (typeof value !== "boolean")
        throw new Unreadable("expected true or false");
    return value;
};
const unsigned = (max) => (value) => {
    if (!(value instanceof Num) || value.int === null || value.int < 0n || value.int > max)
        throw new Unreadable(`expected a whole number from 0 to ${max}`);
    return value.int;
};
export const u64 = unsigned(U64);
const small = (max) => (value) => Number(unsigned(max)(value));
export const u8 = small(U8);
export const u32 = small(U32);
export const list = (item) => (value) => {
    if (!Array.isArray(value))
        throw new Unreadable("expected a list");
    return value.map(item);
};
/** A value that may be null. */
export const optional = (inner) => (value) => value === null ? undefined : inner(value);
export const anyValue = (value) => value;
const required = (read) => ({ read });
const withDefault = (read, fallback) => ({ read, fallback });
/** A field of the host's part of a call: it may be left out or null. */
const maybe = (read) => ({ read: optional(read), fallback: () => undefined });
/**
 * A field of the request that may be left out, and only left out. A null there is refused: it
 * would read as "no limit" where the caller may have meant to write one.
 */
const present = (read) => ({ read, fallback: () => undefined });
/**
 * An object with exactly these fields. The Rust reader also takes a list with the fields in
 * order, so this one does too: what one engine reads, the other must read the same.
 */
export function struct(fields, { denyUnknown = true, asList = true, denyRepeated = true } = {}) {
    const names = Object.keys(fields);
    return (value) => {
        const out = {};
        const missing = (name) => {
            const fallback = fields[name].fallback;
            if (!fallback)
                throw new Unreadable(`missing field ${name}`);
            return fallback();
        };
        if (value instanceof Map) {
            if (denyUnknown)
                for (const key of value.keys())
                    if (!names.includes(key))
                        throw new Unreadable(`unknown field ${JSON.stringify(key)}`);
            if (denyRepeated)
                for (const key of repeatedKeys(value) ?? [])
                    throw new Unreadable(`duplicate field ${JSON.stringify(key)}`);
            for (const name of names) {
                const given = value.get(name);
                out[name] = given === undefined ? missing(name) : fields[name].read(given);
            }
        }
        else if (asList && Array.isArray(value)) {
            if (value.length > names.length)
                throw new Unreadable("too many values");
            names.forEach((name, i) => {
                const given = value[i];
                out[name] = given === undefined ? missing(name) : fields[name].read(given);
            });
        }
        else
            throw new Unreadable("expected an object");
        for (const name of names)
            if (out[name] === undefined)
                delete out[name];
        return out;
    };
}
/** The first shape that reads. */
function oneOf(...shapes) {
    return (value) => {
        for (const shape of shapes) {
            try {
                return shape(value);
            }
            catch (error) {
                if (!(error instanceof Unreadable))
                    throw error;
            }
        }
        throw new Unreadable("the value matches none of the accepted shapes");
    };
}
const checkName = (value) => {
    let name = value;
    if (value instanceof Map && value.size === 1) {
        const [[key, unit]] = [...value];
        if (unit !== null || repeatedKeys(value))
            throw new Unreadable("expected a check name");
        name = key;
    }
    if (typeof name !== "string" || !CHECK_NAMES.includes(name))
        throw new Unreadable("expected a check name");
    return name;
};
// One of several shapes told apart by their fields: the Rust reader takes these as objects only.
const part = oneOf(struct({ utf8: required(string) }, { asList: false }), struct({ hex: required(string) }, { asList: false }), struct({ expect: required(string), bytes: present(u32) }, { asList: false }));
const hashRule = struct({ hash: required(string), parts: required(list(part)) });
export const bindingSpec = oneOf(string, hashRule);
const expect = struct({
    nonce: present(string),
    report_data: present(string),
    user_data: present(string),
    public_key: present(string),
    tls_exporter: present(string),
    tls_spki_sha256: present(string),
    workload_digest: present(string),
});
const snpTcb = struct({
    bootloader: withDefault(u8, () => 0),
    tee: withDefault(u8, () => 0),
    snp: withDefault(u8, () => 0),
    microcode: withDefault(u8, () => 0),
    fmc: present(u8),
});
const snpPolicy = struct({
    min_tcb: present(snpTcb),
    allow_migration_agent: withDefault(boolean, () => false),
    require_single_socket: withDefault(boolean, () => false),
    min_guest_svn: withDefault(u32, () => 0),
    max_vmpl: present(u32),
    allowed_products: present(list(string)),
    allowed_signers: present(list(string)),
});
const tdxPolicy = struct({
    min_tcb_evaluation_data_number: present(u32),
    allow_zero_rtmr2_uki: withDefault(boolean, () => false),
});
const measurementRule = (value) => {
    if (!(value instanceof Map))
        throw new Unreadable("a measurement rule is an object");
    const rule = new Map();
    for (const name of [...value.keys()].sort())
        rule.set(name, string(value.get(name)));
    return rule;
};
const measurementPolicy = (value) => {
    if (value === "any")
        return "any";
    if (value instanceof Map && value.size === 1 && value.has("allow"))
        return { allow: list(measurementRule)(value.get("allow")) };
    throw new Unreadable('measurements must be "any" or {"allow": [...]}');
};
const defaultSnpPolicy = () => ({ allow_migration_agent: false, require_single_socket: false, min_guest_svn: 0 });
const defaultPolicy = () => ({ allowed_tcb_statuses: ["UpToDate"], optional_checks: [], require_gpu: true, snp: defaultSnpPolicy(), tdx: { allow_zero_rtmr2_uki: false } });
const workloadLayer = struct({ name: required(string), sha256: required(string), bytes: present(u64) });
export const workloadManifest = struct({
    schema: required(string),
    baseDigest: required(string),
    layers: required(list(workloadLayer)),
    profileDigest: present(string),
});
export const workloadDigestCall = struct({ manifest: required(workloadManifest) });
const policy = struct({
    allowed_tcb_statuses: withDefault(list(string), () => ["UpToDate"]),
    optional_checks: withDefault(list(checkName), () => []),
    measurements: present(measurementPolicy),
    require_gpu: withDefault(boolean, () => true),
    max_age_seconds: present(u64),
    snp: withDefault(snpPolicy, defaultSnpPolicy),
    tdx: withDefault(tdxPolicy, () => ({ allow_zero_rtmr2_uki: false })),
    workload_manifest: present(workloadManifest),
});
const collateral = struct({
    // A null here is a value: collateral that is not an object, which the TDX verifier refuses.
    tdx: present(anyValue),
    snp_certs: withDefault(list(string), () => []),
});
export const request = struct({
    provider: required(string),
    evidence: required(anyValue),
    expect: withDefault(expect, () => ({})),
    policy: withDefault(policy, defaultPolicy),
    binding: present(bindingSpec),
    collateral: present(collateral),
});
const providerDescriptor = struct({
    id: required(string),
    title: withDefault(string, () => ""),
    hardware: required(list(string)),
    binding: required(bindingSpec),
    dstack: withDefault(boolean, () => false),
    gaps: withDefault(list(string), () => []),
});
const customAnchors = struct({
    amd_ark_spki_sha256: maybe(list(string)),
    nitro_root_der_sha256: maybe(list(string)),
    intel_root_ca_der: maybe(string),
});
export const host = struct({
    now: required(u64),
    anchors: maybe(customAnchors),
    providers: withDefault(list(providerDescriptor), () => []),
});
export const call = struct({ request: required(request), host: required(host) });
export const hostOnly = struct({ host: maybe(host) });
export const exporterCall = struct({
    hash: required(string),
    exporter_master_secret: required(string),
    label: required(string),
    context: withDefault(string, () => ""),
    length: required(u64),
});
export { required, withDefault, maybe, present };
// ---------- policy ----------
/** Every name a measurement rule may use, over all hardware kinds. */
export const MEASUREMENT_NAMES = [
    "mr_td", "mr_config_id", "mr_owner", "mr_owner_config", "mr_seam", "rtmr0", "rtmr1", "rtmr2", "rtmr3",
    "compose_hash", "os_image_hash", "app_id", "measurement", "host_data", "id_key_digest", "author_key_digest", "family_id", "image_id",
    ...Array.from({ length: 32 }, (_, i) => `pcr${i}`),
];
/**
 * Values that identify a workload only beside the measurements that make them trustworthy.
 * A rule that names one of `names` must also name all of `all` and, when `any` is not empty,
 * one of `any`: alone, the value is whatever the host or an unpinned guest kernel wrote.
 */
const DEPENDENT_MEASUREMENTS = [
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
const GUEST_PINS = [
    { hardware: "tdx", all: ["mr_td", "rtmr0", "rtmr1", "rtmr2"], any: [] },
    { hardware: "sev-snp", all: [], any: ["measurement", "id_key_digest", "author_key_digest"] },
    { hardware: "nitro", all: [], any: ["pcr0", "pcr8"] },
];
function pinsGuest({ hardware, all, any }, rule, allowZeroRtmr2Uki) {
    // All zero is what the hardware reports for something that is not there (no ID block, no
    // signing certificate, nothing measured): it is shared by every guest without one.
    // Exception (explicit opt-in only): on a UKI TDX boot, `rtmr1` measures the entire PE
    // binary (kernel + initrd + embedded cmdline) and `rtmr2` is genuinely all zero.
    const identifies = (name) => {
        const raw = rule.get(name);
        if (raw === undefined)
            return false;
        const hex = raw.replace(/^0x/, "");
        if (allowZeroRtmr2Uki && hardware === "tdx" && name === "rtmr2")
            return /^[a-fA-F0-9]{96}$/.test(hex);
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
export function requirePinnedGuest({ measurements, tdx }, hardware) {
    if (measurements === undefined)
        return;
    const allowZeroRtmr2Uki = Boolean(tdx?.allow_zero_rtmr2_uki);
    if (measurements !== "any" &&
        measurements.allow.every((rule) => GUEST_PINS.some((pin) => pinsGuest(pin, rule, allowZeroRtmr2Uki))) &&
        measurements.allow.some((rule) => GUEST_PINS.some((pin) => pin.hardware === hardware && pinsGuest(pin, rule, allowZeroRtmr2Uki))))
        return;
    throw VerifyError.unsupported("a workload digest is written by the guest, so it identifies a workload only in a guest that is pinned: every measurements.allow rule must name mr_td, rtmr0, rtmr1 and rtmr2 (TDX; all-zero rtmr2 requires policy.tdx.allow_zero_rtmr2_uki: true and an explicit rtmr2 pin), measurement, id_key_digest or author_key_digest (SEV-SNP), or pcr0 or pcr8 (Nitro), with values that are not all zero (all zero means absent), and at least one rule must do so for the hardware of this evidence");
}
/** Refuse a policy that would let a trust anchor fail, or that cannot mean anything. */
export function validatePolicy(p) {
    const notOptional = p.optional_checks.find((name) => !OPTIONAL_ALLOWED.includes(name));
    if (notOptional)
        throw VerifyError.unsupported(`the ${notOptional} check cannot be optional (only tcb, rtmr3, compose and gpu may be)`);
    if (p.allowed_tcb_statuses.length === 0)
        throw VerifyError.unsupported("allowed_tcb_statuses must list at least one status");
    if (p.measurements !== undefined && p.measurements !== "any") {
        const rules = p.measurements.allow;
        if (rules.length === 0)
            throw VerifyError.unsupported("measurements.allow must list at least one rule");
        for (const rule of rules) {
            if (rule.size === 0)
                throw VerifyError.unsupported("a measurement rule with no fields would match anything");
            for (const [name, value] of rule) {
                if (!MEASUREMENT_NAMES.includes(name))
                    throw VerifyError.unsupported(`${name} is not a measurement`);
                const hex = value.startsWith("0x") ? value.slice(2) : value;
                if (hex === "" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex))
                    throw VerifyError.unsupported(`the ${name} rule value is not hex`);
            }
            for (const dependent of DEPENDENT_MEASUREMENTS) {
                const name = dependent.names.find((n) => rule.has(n));
                if (name === undefined)
                    continue;
                const pinned = dependent.all.every((other) => rule.has(other)) && (dependent.any.length === 0 || dependent.any.some((other) => rule.has(other)));
                if (!pinned)
                    throw VerifyError.unsupported(`a measurement rule names ${name} alone: ${dependent.why}`);
            }
        }
    }
    const lists = [
        [p.snp.allowed_products, ["Milan", "Genoa", "Turin"]],
        [p.snp.allowed_signers, ["vcek", "vlek"]],
    ];
    for (const [given, allowed] of lists) {
        if (given && (given.length === 0 || given.some((v) => !allowed.includes(v))))
            throw VerifyError.unsupported(`the list must name some of ${allowed.join(", ")}`);
    }
}
//# sourceMappingURL=model.js.map