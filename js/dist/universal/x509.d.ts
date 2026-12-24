export type PublicKey = {
    kind: "p384";
    point: Uint8Array;
} | {
    kind: "rsa";
    spki: Uint8Array;
    size: number;
} | {
    kind: "other";
};
/** ECDSA P-384 over SHA-384 with the signature as r‖s (96 bytes). Any failure is false. */
export declare function verifyP384Raw(point: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
/** The same with the signature as DER `SEQUENCE { r, s }`, read strictly. */
export declare function verifyP384Der(point: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
export declare class Cert {
    readonly der: Uint8Array;
    private readonly tbs;
    private readonly signatureAlgorithm;
    private readonly signature;
    private readonly issuer;
    private readonly subject;
    private readonly notBefore;
    private readonly notAfter;
    private readonly spki;
    private readonly keyAlgorithm;
    private readonly key;
    private readonly extensions;
    private constructor();
    /** Parse one DER certificate. Throws DerError for anything the strict reader refuses. */
    static parse(der: Uint8Array): Cert;
    static tryParse(der: Uint8Array): Cert | undefined;
    derSha256Hex(): string;
    spkiSha256Hex(): string;
    publicKey(): PublicKey;
    isP384(): boolean;
    isRsa(): boolean;
    /** The subject's common name, found the way the Rust engine finds it: in the printed name, split on commas. */
    subjectCn(): string | undefined;
    isSelfIssued(): boolean;
    issuedByName(issuer: Cert): boolean;
    /** Why the certificate is not valid at `now` (Unix seconds), or undefined when it is. */
    invalidAt(now: bigint): string | undefined;
    /** The one extension of this type, decoded by `read`. Undefined when absent; throws when it is there twice or does not decode. */
    private single;
    /**
     * `null` when this is not a CA certificate; otherwise its path length limit, `undefined` for none.
     * A CA has basicConstraints with cA set and, when it has a keyUsage, keyCertSign in it.
     */
    caPathLen(): number | undefined | null;
    /** A critical extension that is neither basicConstraints nor keyUsage (RFC 5280 §4.2: such a certificate is rejected). */
    unknownCriticalExtension(): string | undefined;
    /** The value of the first extension of this type (dotted OID). */
    extension(dotted: string): Uint8Array | undefined;
    /** Why this certificate's signature by `issuer` does not hold, or undefined when it does. */
    notSignedBy(issuer: Cert): Promise<string | undefined>;
}
/** A DER INTEGER from 0 to 255 in its one form, as AMD writes a security patch level. */
export declare function derSmallInteger(value: Uint8Array): number | undefined;
/** A short DER string (IA5String, UTF8String or PrintableString) as text. */
export declare function derText(value: Uint8Array): string | undefined;
