import { type Binding } from "./bindings.ts";
import { type HardwareEvidence } from "./hardware.ts";
import { type Json } from "./json.ts";
import { type Host, type Request } from "./model.ts";
import type { ProviderInfo } from "./types.ts";
/** What a dstack workload adds to a TDX quote (SPEC §5.8, §5.9). */
export interface DstackWorkload {
    /** The runtime event log: a JSON array, or JSON text of one. */
    eventLog?: Json;
    appCompose?: string;
    /** What the report says the compose hash is. Shown in a detail, never used. */
    claimedComposeHash?: string;
}
export interface Bundle {
    hardware: HardwareEvidence;
    binding: Binding;
    /** Set when the evidence describes a dstack workload: adds the `rtmr3` and `compose` checks. */
    dstack?: DstackWorkload;
    /** Set when the provider's evidence should carry GPU evidence: whether it does. Adds the `gpu` check. */
    gpu?: boolean;
    /** The workload digest the guest says it runs: a claim, until the binding commits to it and it is the pinned one. */
    workloadDigest?: string;
}
export interface Adapter {
    info(): ProviderInfo;
    /** Read `request.evidence`. Throws VerifyError `evidence_malformed` for a shape this provider never sends. */
    bundle(request: Request): Bundle;
}
/**
 * The canonical evidence shape (UNIVERSAL §3.2): exactly one of `tdx`, `snp`, `nitro`, and
 * for a dstack workload `event_log` and `app_compose` beside `tdx`, and optionally the
 * `workload_digest` the guest says it runs.
 */
export declare function canonical(evidence: Json, allowed: readonly string[], provider: string): {
    hardware: HardwareEvidence;
    workload?: DstackWorkload;
    claimed: {
        workloadDigest?: string;
    };
};
/** The built-in adapters, in the order `providers` lists them. */
export declare const BUILTIN: readonly Adapter[];
/** Refuse a host registry that is malformed or would shadow a built-in provider. */
export declare function validateHost(host: Host): void;
/** Every provider this engine can verify: the built-in ones, then the host's. */
export declare function listProviders(host: Host): ProviderInfo[];
/** The adapter for a provider id: built-in first, then the host's registry. */
export declare function findProvider(id: string, host: Host): Adapter;
