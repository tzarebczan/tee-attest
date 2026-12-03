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
export declare function memoryPins(initial?: Record<string, readonly Pin[]>): PinStore;
/** Browser storage (localStorage or anything with the same three methods). */
export declare function storagePins(storage: Pick<Storage, "getItem" | "setItem">, prefix?: string): PinStore;
export interface MeasurementPolicy {
    /** Accept only these (any field left out matches anything). */
    readonly allow?: ReadonlyArray<Partial<Omit<Pin, "pinnedAt">>>;
    /** Trust on first use. Default: in-memory pins (which only protect one process's lifetime). */
    readonly pins?: PinStore | false;
    /** Pin new measurements instead of rejecting them. Set once, after reviewing a change. */
    readonly acceptNew?: boolean;
    /** Final say: return false (or throw) to reject. */
    readonly decide?: (input: {
        provider: string;
        model: string;
        role: Role;
        measurements: Measurements;
        firstUse: boolean;
    }) => boolean | Promise<boolean>;
}
export declare const pinKey: (provider: string, role: Role, model: string) => string;
/** Refuse a measurement policy that cannot mean what it says. */
export declare function validateMeasurementPolicy(policy: MeasurementPolicy): MeasurementPolicy;
export interface MeasurementVerdict {
    readonly ok: boolean;
    readonly detail: string;
}
export interface MeasurementJudgement {
    readonly verdicts: MeasurementVerdict[];
    /** Write the pins this judgement adds. Call only when the whole attestation is accepted. */
    commit(): Promise<void>;
}
/** Run `work` with exclusive use of `store` in this process (read, judge, write as one step). */
export declare function withPinLock<T>(store: PinStore | undefined, work: () => Promise<T>): Promise<T>;
/**
 * Judge every passing enclave of one attestation. Enclaves of one model need
 * not run the same build, so the first check pins every build it sees. Nothing is
 * written until `commit()`.
 */
export declare function judgeMeasurements(policy: MeasurementPolicy, store: PinStore | undefined, provider: string, model: string, enclaves: ReadonlyArray<{
    role: Role;
    measurements: Measurements;
}>, now?: () => string): Promise<MeasurementJudgement>;
