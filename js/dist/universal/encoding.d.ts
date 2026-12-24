export declare function hexEncode(bytes: Uint8Array): string;
/** Hex of either case and even length, with no prefix. Undefined for anything else. */
export declare function hexDecode(text: string): Uint8Array | undefined;
export declare const isHexDigits: (text: string) => boolean;
/** Standard base64 with its padding and no stray bits: one text for one value. */
export declare function base64Decode(text: string): Uint8Array | undefined;
export declare const sha256Hex: (bytes: Uint8Array) => string;
/** Decode one binary field. `max` bounds the decoded length. */
export declare function binary(field: string, value: string, max: number): Uint8Array;
/** A hex field of a bounded byte length. */
export declare function hexBounded(field: string, value: string, min: number, max: number): Uint8Array;
/** One or more certificates: PEM text (any number of blocks) or one DER value as a binary field. */
export declare function certificates(field: string, value: string): Uint8Array[];
/** Every CERTIFICATE block of a PEM text, as DER. */
export declare function pemCertificates(field: string, text: string): Uint8Array[];
/** A hex value shortened for a detail line; anything that is not hex is never echoed. */
export declare function shortHex(text: string): string;
export declare function equalBytes(a: Uint8Array, b: Uint8Array): boolean;
export declare function compareBytes(a: Uint8Array, b: Uint8Array): number;
export declare function concatBytes(...parts: Uint8Array[]): Uint8Array;
export declare const utf8Bytes: (text: string) => Uint8Array;
