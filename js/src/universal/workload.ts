// Content-addressed workloads: the `workload/v1` manifest and its digest (UNIVERSAL §8.3).
//
// A manifest names a base and an ordered list of immutable layers by their SHA-256. Its digest
// is one value for the whole composition. The manifest is the caller's statement of what should
// run and proves nothing by itself: the engine compares its digest with the one the evidence is
// bound to.

import { sha256Hex, utf8Bytes } from "./encoding.ts";
import { VerifyError, type WorkloadManifest } from "./model.ts";

export const WORKLOAD_SCHEMA = "workload/v1";
const MAX_LAYERS = 128;
const MAX_SAFE_INTEGER = BigInt(Number.MAX_SAFE_INTEGER);

/** A SHA-256 as a workload writes it: 64 lowercase hex characters, with no prefix. */
export const isDigest = (value: string): boolean => value.length === 64 && /^[0-9a-f]+$/.test(value);

/** Printable ASCII that JSON writes without an escape, so every port hashes the same bytes. */
const isLayerName = (name: string): boolean => name.length <= 128 && /^[A-Za-z0-9._/@:+-]+$/.test(name) && !name.endsWith("\n");

export function validateManifest(manifest: WorkloadManifest): void {
  const refuse = (why: string): never => {
    throw VerifyError.unsupported(`the workload manifest ${why}`);
  };
  if (manifest.schema !== WORKLOAD_SCHEMA) refuse(`has another schema than "${WORKLOAD_SCHEMA}"`);
  if (!isDigest(manifest.baseDigest)) refuse("has a baseDigest that is not 64 lowercase hex characters");
  if (manifest.profileDigest !== undefined && !isDigest(manifest.profileDigest)) refuse("has a profileDigest that is not 64 lowercase hex characters");
  if (manifest.layers.length === 0 || manifest.layers.length > MAX_LAYERS) refuse(`must have 1 to ${MAX_LAYERS} layers`);
  const seen = new Set<string>();
  manifest.layers.forEach((layer, i) => {
    if (!isLayerName(layer.name)) refuse(`names layer ${i} with something else than 1 to 128 of A-Z a-z 0-9 . _ / @ : + -`);
    if (seen.has(layer.name)) refuse(`names layer ${i} like an earlier one`);
    seen.add(layer.name);
    if (!isDigest(layer.sha256)) refuse(`has a sha256 for layer ${i} that is not 64 lowercase hex characters`);
    if (layer.bytes !== undefined && layer.bytes > MAX_SAFE_INTEGER) refuse(`has a size for layer ${i} above 2^53 - 1`);
  });
}

/** SHA-256 over the manifest's RFC 8785 (JCS) form: sorted keys, no whitespace. A manifest that is not well formed has no digest. */
export function workloadDigest(manifest: WorkloadManifest): string {
  validateManifest(manifest);
  const layers = manifest.layers.map(({ name, sha256, bytes }) => `{${bytes === undefined ? "" : `"bytes":${bytes},`}"name":"${name}","sha256":"${sha256}"}`);
  const profile = manifest.profileDigest === undefined ? "" : `"profileDigest":"${manifest.profileDigest}",`;
  return sha256Hex(utf8Bytes(`{"baseDigest":"${manifest.baseDigest}","layers":[${layers.join(",")}],${profile}"schema":"${manifest.schema}"}`));
}

/** What a request says about its workload, for a binding that commits to a workload digest. */
export interface WorkloadClaim {
  /** The digest the caller pins: `expect.workload_digest`, else the manifest's. */
  pinned?: string;
  /** The digest of `policy.workload_manifest`. */
  manifest?: string;
  /** The digest the guest says it runs (`evidence.workload_digest`). */
  observed?: string;
}

export type WorkloadJudgement = { digest: string } | { result: "workload_digest_missing" | "workload_digest_mismatch" | "attestation_rejected"; why: string };

/** Judge the claim. `bound`: the evidence commits to the observed digest. */
export function judgeWorkload({ pinned, manifest, observed }: WorkloadClaim, bound: boolean): WorkloadJudgement {
  if (pinned === undefined) return { result: "workload_digest_missing", why: "neither expect.workload_digest nor policy.workload_manifest was given: no workload is pinned" };
  if (manifest !== undefined && manifest !== pinned) return { result: "workload_digest_mismatch", why: "the workload manifest does not have the digest expect.workload_digest pins" };
  if (observed === undefined) return { result: "workload_digest_missing", why: "the evidence does not say which workload digest it is bound to (evidence.workload_digest)" };
  if (observed !== pinned) return { result: "workload_digest_mismatch", why: "the evidence is for another workload digest than the pinned one" };
  if (!bound) return { result: "attestation_rejected", why: "the evidence is not bound to the workload digest it names" };
  return { digest: pinned };
}
