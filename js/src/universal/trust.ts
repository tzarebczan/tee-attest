// The roots every verdict rests on (UNIVERSAL §4).
//
// Production roots are fixed here. Other roots (a simulator, a private PKI, the synthetic
// chains of the test vectors) come only from the host, never from a request, and a verdict
// reached under them says `trust_anchors: "custom"`.

import type { Host } from "./model.ts";

/** AMD root keys (ARK), by SHA-256 of the certificate's SubjectPublicKeyInfo. The same pins as the Rust engine. */
export const AMD_ARK_SPKI_SHA256: readonly (readonly [product: string, sha256: string])[] = [
  ["Milan", "9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9"],
  ["Genoa", "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831"],
  ["Turin", "4f125410563a2ab9a50356f9243f6fe0b6f73de98603f53f90339c70e9d7ad08"],
];

/** AWS Nitro Enclaves root certificate (`aws.nitro-enclaves`, valid to 2049-10-28), by SHA-256 of its DER. */
export const AWS_NITRO_ROOT_DER_SHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

const asciiLower = (text: string): string => text.replace(/[A-Z]/g, (c) => c.toLowerCase());

/** The accepted AMD roots as `[product, spki sha256]`, and whether they are the host's own. */
export function amdRoots(host: Host): { pins: (readonly [string, string])[]; custom: boolean } {
  const list = host.anchors?.amd_ark_spki_sha256;
  if (list) return { pins: list.map((pin) => ["", asciiLower(pin)] as const), custom: true };
  return { pins: [...AMD_ARK_SPKI_SHA256], custom: false };
}

/** The accepted Nitro roots (DER sha256), and whether they are the host's own. */
export function nitroRoots(host: Host): { pins: string[]; custom: boolean } {
  const list = host.anchors?.nitro_root_der_sha256;
  if (list) return { pins: list.map(asciiLower), custom: true };
  return { pins: [AWS_NITRO_ROOT_DER_SHA256], custom: false };
}

/** A custom Intel root, when the host set one (DER as hex). */
export const intelRoot = (host: Host): string | undefined => host.anchors?.intel_root_ca_der;
