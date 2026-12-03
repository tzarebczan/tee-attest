// Which measured software is acceptable. Three sources, combinable:
//   allowlist   published values you reviewed (e.g. a provider's release notes or a transparency log)
//   pins        trust on first use: what the first passing check saw, then firm
//   callback    your own decision (e.g. look the compose hash up in a registry)
// A deployment that matches none is rejected with `measurements_changed` until a person accepts it.

import type { Measurements, Role } from "./enclave.ts";
import { TeeError } from "./errors.ts";

export interface Pin {
  readonly mrTd: string;
  readonly composeHash: string;
  readonly osImageHash: string;
  readonly pinnedAt: string;
}

export interface PinStore {
  get(key: string): Promise<readonly Pin[] | undefined>;
  set(key: string, pins: readonly Pin[]): Promise<void>;
}

export function memoryPins(initial: Record<string, readonly Pin[]> = {}): PinStore {
  const pins = new Map(Object.entries(initial));
  return {
    get: async (key) => pins.get(key),
    set: async (key, list) => {
      pins.set(key, list);
    },
  };
}

/** Browser storage (localStorage or anything with the same three methods). */
export function storagePins(storage: Pick<Storage, "getItem" | "setItem">, prefix = "tee-attest:pins:"): PinStore {
  return {
    get: async (key) => {
      const text = storage.getItem(prefix + key);
      return text ? (JSON.parse(text) as Pin[]) : undefined;
    },
    set: async (key, list) => storage.setItem(prefix + key, JSON.stringify(list)),
  };
}

export interface MeasurementPolicy {
  /** Accept only these (any field left out matches anything). */
  readonly allow?: ReadonlyArray<Partial<Omit<Pin, "pinnedAt">>>;
  /** Trust on first use. Default: in-memory pins (which only protect one process's lifetime). */
  readonly pins?: PinStore | false;
  /** Pin new measurements instead of rejecting them. Set once, after reviewing a change. */
  readonly acceptNew?: boolean;
  /** Final say: return false (or throw) to reject. */
  readonly decide?: (input: { provider: string; model: string; role: Role; measurements: Measurements; firstUse: boolean }) => boolean | Promise<boolean>;
}

export const pinKey = (provider: string, role: Role, model: string): string => `${provider}:${role}:${model}`;

const same = (pin: Omit<Pin, "pinnedAt">, m: Measurements) =>
  pin.mrTd === m.mrTd && pin.composeHash === m.composeHash && pin.osImageHash === m.osImageHash;

// A rule field never matches an unmeasured (empty) value (SPEC §6).
const field = (rule: string | undefined, value: string) => rule === undefined || (value !== "" && rule.toLowerCase() === value);
const matchesAllow = (rule: Partial<Omit<Pin, "pinnedAt">>, m: Measurements) =>
  field(rule.mrTd, m.mrTd) && field(rule.composeHash, m.composeHash) && field(rule.osImageHash, m.osImageHash);

/** Refuse a measurement policy that cannot mean what it says. */
export function validateMeasurementPolicy(policy: MeasurementPolicy): MeasurementPolicy {
  for (const rule of policy.allow ?? [])
    if (rule.mrTd === undefined && rule.composeHash === undefined && rule.osImageHash === undefined)
      throw new TeeError("unsupported_request", "an allow rule with no fields would accept anything");
  return policy;
}

export interface MeasurementVerdict {
  readonly ok: boolean;
  readonly detail: string;
}

export interface MeasurementJudgement {
  readonly verdicts: MeasurementVerdict[];
  /** Write the pins this judgement adds. Call only when the whole attestation is accepted. */
  commit(): Promise<void>;
}

const locks = new WeakMap<object, Promise<unknown>>();

/** Run `work` with exclusive use of `store` in this process (read, judge, write as one step). */
export async function withPinLock<T>(store: PinStore | undefined, work: () => Promise<T>): Promise<T> {
  if (!store) return work();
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
export async function judgeMeasurements(
  policy: MeasurementPolicy,
  store: PinStore | undefined,
  provider: string,
  model: string,
  enclaves: ReadonlyArray<{ role: Role; measurements: Measurements }>,
  now: () => string = () => new Date().toISOString(),
): Promise<MeasurementJudgement> {
  const loaded = new Map<string, Pin[]>();
  const firstUse = new Set<string>();
  const changed = new Set<string>();
  const verdicts: MeasurementVerdict[] = [];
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
        if (!existing || existing.length === 0) firstUse.add(key);
      }
      const list = loaded.get(key) as Pin[];
      if (list.some((pin) => same(pin, m))) detail = "matches pinned measurements";
      else if (firstUse.has(key) || policy.acceptNew) {
        list.push({ mrTd: m.mrTd, composeHash: m.composeHash, osImageHash: m.osImageHash, pinnedAt: now() });
        changed.add(key);
        detail = firstUse.has(key) ? "first use: measurements pinned" : "new measurements accepted and pinned";
      } else {
        ok = false;
        detail = `the deployment changed since it was pinned (compose ${m.composeHash.slice(0, 16) || "unmeasured"}); review it, then accept`;
      }
    }
    if (ok && policy.decide) {
      try {
        ok = (await policy.decide({ provider, model, role, measurements: m, firstUse: firstUse.has(key) })) === true;
        if (!ok) detail = "refused by the measurement callback";
      } catch (error) {
        ok = false;
        detail = `refused by the measurement callback: ${(error as Error).message}`;
      }
    }
    verdicts.push({ ok, detail });
  }
  return {
    verdicts,
    commit: async () => {
      if (store) for (const key of changed) await store.set(key, loaded.get(key) ?? []);
    },
  };
}
