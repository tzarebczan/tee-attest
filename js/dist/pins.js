// Which measured software is acceptable. Three sources, combinable:
//   allowlist   published values you reviewed (e.g. a provider's release notes or a transparency log)
//   pins        trust on first use: what the first passing check saw, then firm
//   callback    your own decision (e.g. look the compose hash up in a registry)
// A deployment that matches none is rejected with `measurements_changed` until a person accepts it.
import { TeeError } from "./errors.js";
export function memoryPins(initial = {}) {
    const pins = new Map(Object.entries(initial));
    return {
        get: async (key) => pins.get(key),
        set: async (key, list) => {
            pins.set(key, list);
        },
    };
}
/** Browser storage (localStorage or anything with the same three methods). */
export function storagePins(storage, prefix = "tee-attest:pins:") {
    return {
        get: async (key) => {
            const text = storage.getItem(prefix + key);
            return text ? JSON.parse(text) : undefined;
        },
        set: async (key, list) => storage.setItem(prefix + key, JSON.stringify(list)),
    };
}
export const pinKey = (provider, role, model) => `${provider}:${role}:${model}`;
const same = (pin, m) => pin.mrTd === m.mrTd && pin.composeHash === m.composeHash && pin.osImageHash === m.osImageHash;
// A rule field never matches an unmeasured (empty) value (SPEC §6).
const field = (rule, value) => rule === undefined || (value !== "" && rule.toLowerCase() === value);
const matchesAllow = (rule, m) => field(rule.mrTd, m.mrTd) && field(rule.composeHash, m.composeHash) && field(rule.osImageHash, m.osImageHash);
/** Refuse a measurement policy that cannot mean what it says. */
export function validateMeasurementPolicy(policy) {
    for (const rule of policy.allow ?? [])
        if (rule.mrTd === undefined && rule.composeHash === undefined && rule.osImageHash === undefined)
            throw new TeeError("unsupported_request", "an allow rule with no fields would accept anything");
    return policy;
}
const locks = new WeakMap();
/** Run `work` with exclusive use of `store` in this process (read, judge, write as one step). */
export async function withPinLock(store, work) {
    if (!store)
        return work();
    const before = locks.get(store) ?? Promise.resolve();
    const run = before.then(work, work);
    locks.set(store, run.catch(() => undefined));
    return run;
}
/**
 * Judge every passing enclave of one attestation. Enclaves of one model need
 * not run the same build, so the first check pins every build it sees. Nothing is
 * written until `commit()`.
 */
export async function judgeMeasurements(policy, store, provider, model, enclaves, now = () => new Date().toISOString()) {
    const loaded = new Map();
    const firstUse = new Set();
    const changed = new Set();
    const verdicts = [];
    for (const { role, measurements: m } of enclaves) {
        if (policy.allow && !policy.allow.some((rule) => matchesAllow(rule, m))) {
            verdicts.push({ ok: false, detail: `measurements (compose ${m.composeHash.slice(0, 16) || "unmeasured"}) are not on the allowlist` });
            continue;
        }
        let detail = policy.allow ? "on the allowlist" : "accepted";
        let ok = true;
        const key = pinKey(provider, role, model);
        if (store) {
            if (!loaded.has(key)) {
                const existing = await store.get(key);
                loaded.set(key, existing ? [...existing] : []);
                if (!existing || existing.length === 0)
                    firstUse.add(key);
            }
            const list = loaded.get(key);
            if (list.some((pin) => same(pin, m)))
                detail = "matches pinned measurements";
            else if (firstUse.has(key) || policy.acceptNew) {
                list.push({ mrTd: m.mrTd, composeHash: m.composeHash, osImageHash: m.osImageHash, pinnedAt: now() });
                changed.add(key);
                detail = firstUse.has(key) ? "first use: measurements pinned" : "new measurements accepted and pinned";
            }
            else {
                ok = false;
                detail = `the deployment changed since it was pinned (compose ${m.composeHash.slice(0, 16) || "unmeasured"}); review it, then accept`;
            }
        }
        if (ok && policy.decide) {
            try {
                ok = (await policy.decide({ provider, model, role, measurements: m, firstUse: firstUse.has(key) })) === true;
                if (!ok)
                    detail = "refused by the measurement callback";
            }
            catch (error) {
                ok = false;
                detail = `refused by the measurement callback: ${error.message}`;
            }
        }
        verdicts.push({ ok, detail });
    }
    return {
        verdicts,
        commit: async () => {
            if (store)
                for (const key of changed)
                    await store.set(key, loaded.get(key) ?? []);
        },
    };
}
//# sourceMappingURL=pins.js.map