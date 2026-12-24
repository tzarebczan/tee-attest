export declare class DerError extends Error {
}
export interface Element {
    /** The first identifier octet. */
    tag: number;
    /** 0 universal, 1 application, 2 context-specific, 3 private. */
    cls: number;
    constructed: boolean;
    number: number;
    start: number;
    valueStart: number;
    end: number;
}
export declare const TAG: {
    readonly boolean: 1;
    readonly integer: 2;
    readonly bitString: 3;
    readonly octetString: 4;
    readonly null: 5;
    readonly oid: 6;
    readonly utf8String: 12;
    readonly printableString: 19;
    readonly teletexString: 20;
    readonly ia5String: 22;
    readonly utcTime: 23;
    readonly generalizedTime: 24;
    readonly sequence: 48;
    readonly set: 49;
};
export declare class Reader {
    readonly bytes: Uint8Array;
    readonly end: number;
    at: number;
    constructor(bytes: Uint8Array, at?: number, end?: number);
    get finished(): boolean;
    /** The next element's header, not consumed. Undefined at the end. */
    peek(): Element | undefined;
    /** The next element, whatever its tag. */
    next(): Element;
    /** The next element, which must have this one-octet tag. */
    take(tag: number): Element;
    inside(element: Element): Reader;
    value(element: Element): Uint8Array;
    raw(element: Element): Uint8Array;
    /** Nothing may follow the last element read. */
    finish(): void;
}
/** Whether these are the content bytes of an OBJECT IDENTIFIER the Rust reader keeps (at most 39 bytes, arcs within 32 bits). */
export declare function validOid(value: Uint8Array): boolean;
/** The content bytes of a dotted OBJECT IDENTIFIER. */
export declare function oidBytes(dotted: string): Uint8Array;
/** A dotted OBJECT IDENTIFIER from valid content bytes. */
export declare function oidText(value: Uint8Array): string;
export declare function readOid(reader: Reader): Uint8Array;
export declare function readBoolean(reader: Reader): boolean;
export interface BitString {
    unused: number;
    bytes: Uint8Array;
}
export declare function bitStringOf(value: Uint8Array): BitString;
/** The magnitude of a non-negative INTEGER in its one DER form. */
export declare function unsignedOf(value: Uint8Array): Uint8Array;
/** The content of a signed INTEGER, which must be in its one DER form. */
export declare function signedOf(value: Uint8Array): Uint8Array;
/** UTCTime or GeneralizedTime, whole seconds and Z only, as Unix seconds. */
export declare function readTime(reader: Reader): number;
/** A DER length header for re-encoding a value of this many bytes. */
export declare function lengthBytes(length: number): number[];
