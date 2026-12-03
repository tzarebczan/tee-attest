export interface ParsedCertificate {
    readonly tbs: Uint8Array;
    readonly signatureAlgorithm: string;
    /** The signature (the BIT STRING contents without the unused-bits byte): DER for ECDSA, raw for RSA. */
    readonly signature: Uint8Array;
    readonly spki: Uint8Array;
    /** The SPKI's key bits (for EC, the uncompressed point). */
    readonly publicPoint: Uint8Array;
    readonly notBefore: Date;
    readonly notAfter: Date;
}
export declare function parseCertificate(der: Uint8Array): ParsedCertificate;
export declare const spkiSha256Hex: (spki: Uint8Array) => string;
/**
 * Check a P-384 JWK against its x5c chain: the leaf carries exactly this key, is
 * within its validity, and is signed by x5c[1], whose SPKI sha256 is pinned.
 * NVIDIA's intermediates sign with ECDSA P-384/SHA-384 (005) or RSA/SHA-256 (004).
 * Throws with the reason otherwise.
 */
export declare function checkX5cPinned(jwk: {
    x?: string;
    y?: string;
    x5c?: readonly string[];
}, pinnedIntermediates: readonly string[], now?: Date): Promise<void>;
