import { type Json } from "./json.ts";
import type { CheckName, ErrorCode } from "./types.ts";
export declare class VerifyError extends Error {
    readonly code: ErrorCode;
    readonly needs: unknown[];
    constructor(code: ErrorCode, message: string, needs?: unknown[]);
    static malformed(message: string): VerifyError;
    static unsupported(message: string): VerifyError;
    static unavailable(message: string, needs: unknown[]): VerifyError;
    toJSON(): {
        code: ErrorCode;
        message: string;
        needs?: unknown[];
    };
}
export declare const CHECK_NAMES: readonly CheckName[];
/** The only checks a policy may mark optional (SPEC §5). The others are the trust anchors. */
export declare const OPTIONAL_ALLOWED: readonly CheckName[];
/** The checks that tie evidence to the caller. At least one must run and all that run must pass. */
export declare const BINDING_CHECKS: readonly CheckName[];
export interface Expect {
    nonce?: string;
    report_data?: string;
    user_data?: string;
    public_key?: string;
    tls_exporter?: string;
    tls_spki_sha256?: string;
    workload_digest?: string;
}
export type Part = {
    utf8: string;
} | {
    hex: string;
} | {
    expect: string;
    bytes?: number;
};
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
export type MeasurementPolicy = "any" | {
    allow: Map<string, string>[];
};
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
/** The value is not what the engine reads at this place. */
export declare class Unreadable extends Error {
}
export type Reader<T> = (value: Json) => T;
export declare const string: Reader<string>;
export declare const boolean: Reader<boolean>;
export declare const u64: Reader<bigint>;
export declare const u8: Reader<number>;
export declare const u32: Reader<number>;
export declare const list: <T>(item: Reader<T>) => Reader<T[]>;
/** A value that may be null. */
export declare const optional: <T>(inner: Reader<T>) => Reader<T | undefined>;
export declare const anyValue: Reader<Json>;
type Field<T> = {
    read: Reader<T>;
    fallback?: () => T;
};
type Fields<T> = {
    [K in keyof T]-?: Field<T[K]>;
};
declare const required: <T>(read: Reader<T>) => Field<T>;
declare const withDefault: <T>(read: Reader<T>, fallback: () => T) => Field<T>;
/** A field of the host's part of a call: it may be left out or null. */
declare const maybe: <T>(read: Reader<T>) => Field<T | undefined>;
/**
 * A field of the request that may be left out, and only left out. A null there is refused: it
 * would read as "no limit" where the caller may have meant to write one.
 */
declare const present: <T>(read: Reader<T>) => Field<T | undefined>;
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
export declare function struct<T>(fields: Fields<T>, { denyUnknown, asList, denyRepeated }?: StructOptions): Reader<T>;
export declare const bindingSpec: Reader<BindingSpec>;
export declare const workloadManifest: Reader<WorkloadManifest>;
export declare const workloadDigestCall: Reader<{
    manifest: WorkloadManifest;
}>;
export declare const request: Reader<Request>;
export declare const host: Reader<Host>;
export declare const call: Reader<{
    request: Request;
    host: Host;
}>;
export declare const hostOnly: Reader<{
    host: Host | undefined;
}>;
export interface ExporterCall {
    hash: string;
    exporter_master_secret: string;
    label: string;
    context: string;
    length: bigint;
}
export declare const exporterCall: Reader<ExporterCall>;
export { required, withDefault, maybe, present };
/** Every name a measurement rule may use, over all hardware kinds. */
export declare const MEASUREMENT_NAMES: readonly string[];
/**
 * Refuse a measurement policy under which a workload digest would be the guest's word only: the
 * guest writes the digest itself. With no policy at all the `measurements` check fails.
 *
 * Every rule must pin a guest, and at least one a guest of this `hardware`. A rule for other
 * hardware may stand beside it (one policy for several clouds): it names a measurement this
 * hardware does not have, so it never matches here.
 */
export declare function requirePinnedGuest({ measurements, tdx }: Policy, hardware: string): void;
/** Refuse a policy that would let a trust anchor fail, or that cannot mean anything. */
export declare function validatePolicy(p: Policy): void;
