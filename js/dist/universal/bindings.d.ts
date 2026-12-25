import type { HardwareFacts } from "./hardware.ts";
import { type BindingSpec, type Expect, type HashRule } from "./model.ts";
import type { CheckName } from "./types.ts";
/** A check outcome before the policy decides whether a failure is fatal. */
export type Outcome = [name: CheckName, ok: boolean, detail: string];
declare const EXPECTED_BOUNDS: {
    readonly nonce: readonly [16, 512];
    readonly report_data: readonly [1, 64];
    readonly user_data: readonly [1, 512];
    readonly public_key: readonly [1, 1024];
    readonly tls_exporter: readonly [32, 32];
    readonly tls_spki_sha256: readonly [32, 32];
    readonly workload_digest: readonly [32, 32];
};
type ExpectedName = keyof typeof EXPECTED_BOUNDS;
/** The caller's expectations, decoded and size-checked. */
export type Expected = {
    [K in ExpectedName]?: Uint8Array;
};
export declare function parseExpected(expect: Expect): Expected;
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
export type Binding = {
    kind: "raw";
} | {
    kind: "fields";
} | {
    kind: "hashed";
    rule: HashRule;
} | {
    kind: "dstack-signer";
    signer: DstackSigner;
};
/** `channel/v1`: `SHA-512("tee-attest/channel/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce)`. */
export declare const channelV1: () => HashRule;
export declare const WORKLOAD_V1_DOMAIN = "browser-tee/workload/v1";
/**
 * `workload/v1`: `SHA-512("browser-tee/workload/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce ‖ public_key ‖
 * workload_digest)`, as browser-tee guests compute it. The key is 32 bytes (X25519 or Ed25519).
 */
export declare const workloadV1: () => HashRule;
/** Refuse a rule that binds nothing, or that this engine cannot compute. */
export declare function validateRule(rule: HashRule): void;
/** Resolve a request's choice against what an adapter offers. `offered[0]` is the default. */
export declare function resolveBinding(spec: BindingSpec | undefined, offered: readonly string[], provider: string): Binding;
export declare function bindingName(binding: Binding): string;
/** Whether the evidence commits to a workload digest under this rule: adds the `workload` check. */
export declare const commitsToWorkload: (binding: Binding) => boolean;
export declare function validateHardware(binding: Binding, hardware: string): void;
/** Refuse a rule the hardware cannot carry, and expectations the rule would not check. */
export declare function validateBinding(binding: Binding, expected: Expected, hardware: string): void;
/** Run the binding checks against verified facts. */
export declare function evaluateBinding(binding: Binding, expected: Expected, facts: HardwareFacts): Outcome[];
export {};
