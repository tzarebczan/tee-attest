export declare class Num {
    /** Set when the text was an integer that fits 64 bits (unsigned, or signed when negative). */
    readonly int: bigint | null;
    readonly float: number;
    constructor(int: bigint | null, float: number);
}
export type Json = null | boolean | string | Num | Json[] | Map<string, Json>;
export declare class JsonError extends Error {
}
/**
 * The keys an object's text gave more than once. The object holds the last value of each,
 * which is what a reader of free-form JSON wants. A reader of a fixed shape refuses them.
 */
export declare const repeatedKeys: (object: Map<string, Json>) => ReadonlySet<string> | undefined;
export declare function parseJson(text: string): Json;
export declare const isObject: (value: Json | undefined) => value is Map<string, Json>;
/** A field of an object; undefined for a missing field and for anything that is not an object. */
export declare const field: (value: Json | undefined, name: string) => Json | undefined;
export declare const asString: (value: Json | undefined) => string | undefined;
/** The plain JavaScript value, for the parts of an answer that echo the input. */
export declare function toPlain(value: Json): unknown;
