// Which measured software is acceptable. Three sources, combinable:
//   allowlist   published values you reviewed (e.g. a provider's release notes or a transparency log)
//   pins        trust on first use: what the first passing check saw, then firm
//   callback    your own decision (e.g. look the compose hash up in a registry)
// A deployment that matches none is rejected with `measurements_changed` until a person accepts it.

import type { Measurements, Role } from "./enclave.ts";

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

const matchesAllow = (rule: Partial<Omit<Pin, "pinnedAt">>, m: Measurements) =>
  (rule.mrTd === undefined || rule.mrTd === m.mrTd) &&
  (rule.composeHash === undefined || rule.composeHash === m.composeHash) &&
  (rule.osImageHash === undefined || rule.osImageHash === m.osImageHash);

export interface MeasurementVerdict {
  readonly ok: boolean;
  readonly detail: string;
}

/**
 * Judge every passing enclave of one attestation. Enclaves of one model need
 * not run the same build, so the first check pins every build it sees.
 */
export async function judgeMeasurements(
  policy: MeasurementPolicy,
  store: PinStore | undefined,
  provider: string,
  model: string,
  enclaves: ReadonlyArray<{ role: Role; measurements: Measurements }>,
  now: () => string = () => new Date().toISOString(),
): Promise<MeasurementVerdict[]> {
  const loaded = new Map<string, Pin[] | undefined>();
  const firstUse = new Set<string>();
  const changed = new Set<string>();
  const verdicts: MeasurementVerdict[] = [];
  for (const { role, measurements: m } of enclaves) {
    if (policy.allow && !policy.allow.some((rule) => matchesAllow(rule, m))) {
      verdicts.push({ ok: false, detail: `measurements (compose ${m.composeHash.slice(0, 16)}…) are not on the allowlist` });
      continue;
    }
    let detail = policy.allow ? "on the allowlist" : "accepted";
    let ok = true;
    if (store) {
      const key = pinKey(provider, role, model);
      if (!loaded.has(key)) {
        const existing = await store.get(key);
        loaded.set(key, existing ? [...existing] : undefined);
        if (!existing) firstUse.add(key);
      }
      const list = loaded.get(key) ?? [];
      loaded.set(key, list);
      if (list.some((pin) => same(pin, m))) detail = "matches pinned measurements";
      else if (firstUse.has(key) || policy.acceptNew) {
        list.push({ mrTd: m.mrTd, composeHash: m.composeHash, osImageHash: m.osImageHash, pinnedAt: now() });
        changed.add(key);
        detail = firstUse.has(key) ? "first use: measurements pinned" : "new measurements accepted and pinned";
      } else {
        ok = false;
        detail = `the deployment changed since it was pinned (compose ${m.composeHash.slice(0, 16)}…); review it, then accept`;
      }
    }
    if (ok && policy.decide) {
      try {
        ok = await policy.decide({ provider, model, role, measurements: m, firstUse: firstUse.size > 0 });
        if (!ok) detail = "refused by the measurement callback";
      } catch (error) {
        ok = false;
        detail = `refused by the measurement callback: ${(error as Error).message}`;
      }
    }
    verdicts.push({ ok, detail });
  }
  // Pins are only written when every enclave that was judged here is acceptable.
  if (store && verdicts.every((v) => v.ok)) for (const key of changed) await store.set(key, loaded.get(key) ?? []);
  return verdicts;
}
