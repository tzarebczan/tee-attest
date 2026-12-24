import type { Host } from "./model.ts";
/** AMD root keys (ARK), by SHA-256 of the certificate's SubjectPublicKeyInfo. The same pins as the Rust engine. */
export declare const AMD_ARK_SPKI_SHA256: readonly (readonly [product: string, sha256: string])[];
/** AWS Nitro Enclaves root certificate (`aws.nitro-enclaves`, valid to 2049-10-28), by SHA-256 of its DER. */
export declare const AWS_NITRO_ROOT_DER_SHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
/** The accepted AMD roots as `[product, spki sha256]`, and whether they are the host's own. */
export declare function amdRoots(host: Host): {
    pins: (readonly [string, string])[];
    custom: boolean;
};
/** The accepted Nitro roots (DER sha256), and whether they are the host's own. */
export declare function nitroRoots(host: Host): {
    pins: string[];
    custom: boolean;
};
/** A custom Intel root, when the host set one (DER as hex). */
export declare const intelRoot: (host: Host) => string | undefined;
