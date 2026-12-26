export type Cbor = {
    kind: "uint";
    value: bigint;
} | {
    kind: "nint";
    value: bigint;
} | {
    kind: "bytes";
    value: Uint8Array;
} | {
    kind: "text";
    value: string;
} | {
    kind: "array";
    value: Cbor[];
} | {
    kind: "map";
    value: [Cbor, Cbor][];
} | {
    kind: "tag";
    tag: bigint;
    value: Cbor;
} | {
    kind: "bool";
    value: boolean;
} | {
    kind: "null";
};
export declare class CborError extends Error {
}
export declare function decode(bytes: Uint8Array): Cbor;
export declare function decodeNitroPayload(bytes: Uint8Array): Cbor;
/** The value under a text key of a map. */
export declare function get(map: Cbor, key: string): Cbor | undefined;
/** The value under an unsigned integer key of a map. */
export declare function getInt(map: Cbor, key: bigint): Cbor | undefined;
/** The header of a byte string of this length. */
export declare function bytesHeader(length: number): Uint8Array;
