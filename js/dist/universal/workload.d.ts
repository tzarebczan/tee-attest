import { type WorkloadManifest } from "./model.ts";
export declare const WORKLOAD_SCHEMA = "workload/v1";
/** A SHA-256 as a workload writes it: 64 lowercase hex characters, with no prefix. */
export declare const isDigest: (value: string) => boolean;
export declare function validateManifest(manifest: WorkloadManifest): void;
/** SHA-256 over the manifest's RFC 8785 (JCS) form: sorted keys, no whitespace. A manifest that is not well formed has no digest. */
export declare function workloadDigest(manifest: WorkloadManifest): string;
/** What a request says about its workload, for a binding that commits to a workload digest. */
export interface WorkloadClaim {
    /** The digest the caller pins: `expect.workload_digest`, else the manifest's. */
    pinned?: string;
    /** The digest of `policy.workload_manifest`. */
    manifest?: string;
    /** The digest the guest says it runs (`evidence.workload_digest`). */
    observed?: string;
}
export type WorkloadJudgement = {
    digest: string;
} | {
    result: "workload_digest_missing" | "workload_digest_mismatch" | "attestation_rejected";
    why: string;
};
/** Judge the claim. `bound`: the evidence commits to the observed digest. */
export declare function judgeWorkload({ pinned, manifest, observed }: WorkloadClaim, bound: boolean): WorkloadJudgement;
