// JSON text as the Rust engine's parser (serde_json) reads it.
//
// The engine's answer depends on details JSON.parse hides: which numbers are integers, how deep
// a value may nest, and that a lone surrogate or a number too large for a double is an error.
// Objects become Maps, so a key like "__proto__" is only ever a key.
export class Num {
    /** Set when the text was an integer that fits 64 bits (unsigned, or signed when negative). */
    int;
    float;
    constructor(int, float) {
        this.int = int;
        this.float = float;
    }
}
export class JsonError extends Error {
}
const repeated = new WeakMap();
/**
 * The keys an object's text gave more than once. The object holds the last value of each,
 * which is what a reader of free-form JSON wants. A reader of a fixed shape refuses them.
 */
export const repeatedKeys = (object) => repeated.get(object);
const MAX_DEPTH = 128;
const U64_MAX = (1n << 64n) - 1n;
const I64_MIN_MAGNITUDE = 1n << 63n;
const isDigit = (c) => c !== undefined && c >= "0" && c <= "9";
export function parseJson(text) {
    let at = 0;
    let depth = 0;
    const fail = (why) => {
        throw new JsonError(`${why} at character ${at}`);
    };
    const space = () => {
        for (;;) {
            const c = text.charCodeAt(at);
            if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09)
                at++;
            else
                return;
        }
    };
    const enter = () => {
        depth++;
        if (depth >= MAX_DEPTH)
            fail("recursion limit exceeded");
        at++;
    };
    function literal(word, value) {
        if (!text.startsWith(word, at))
            fail("expected a value");
        at += word.length;
        return value;
    }
    function number() {
        const start = at;
        const negative = text[at] === "-";
        if (negative)
            at++;
        const digitsStart = at;
        if (text[at] === "0") {
            at++;
            if (isDigit(text[at]))
                fail("a number has a leading zero");
        }
        else if (isDigit(text[at])) {
            while (isDigit(text[at]))
                at++;
        }
        else
            fail("invalid number");
        const digits = text.slice(digitsStart, at);
        let integer = true;
        if (text[at] === ".") {
            integer = false;
            at++;
            if (!isDigit(text[at]))
                fail("invalid number");
            while (isDigit(text[at]))
                at++;
        }
        if (text[at] === "e" || text[at] === "E") {
            integer = false;
            at++;
            if (text[at] === "+" || text[at] === "-")
                at++;
            if (!isDigit(text[at]))
                fail("invalid number");
            while (isDigit(text[at]))
                at++;
        }
        if (integer) {
            const magnitude = BigInt(digits);
            if (!negative && magnitude <= U64_MAX)
                return new Num(magnitude, Number(magnitude));
            if (negative && magnitude !== 0n && magnitude <= I64_MIN_MAGNITUDE)
                return new Num(-magnitude, -Number(magnitude));
        }
        const float = Number(text.slice(start, at));
        if (!Number.isFinite(float))
            fail("number out of range");
        return new Num(null, float);
    }
    function hex4() {
        const digits = text.slice(at, at + 4);
        if (!/^[0-9a-fA-F]{4}$/.test(digits))
            fail("invalid escape");
        at += 4;
        return Number.parseInt(digits, 16);
    }
    function unicodeEscape() {
        const first = hex4();
        if (first >= 0xdc00 && first <= 0xdfff)
            fail("lone surrogate in a string");
        if (first < 0xd800 || first > 0xdbff)
            return String.fromCharCode(first);
        if (text[at] !== "\\" || text[at + 1] !== "u")
            fail("lone surrogate in a string");
        at += 2;
        const second = hex4();
        if (second < 0xdc00 || second > 0xdfff)
            fail("lone surrogate in a string");
        return String.fromCharCode(first, second);
    }
    function string() {
        at++;
        let out = "";
        let from = at;
        for (;;) {
            if (at >= text.length)
                fail("a string does not end");
            const c = text.charCodeAt(at);
            if (c === 0x22) {
                out += text.slice(from, at);
                at++;
                return out;
            }
            if (c < 0x20)
                fail("control character in a string");
            if (c === 0x5c) {
                out += text.slice(from, at);
                at++;
                const escape = text[at++];
                if (escape === '"' || escape === "\\" || escape === "/")
                    out += escape;
                else if (escape === "b")
                    out += "\b";
                else if (escape === "f")
                    out += "\f";
                else if (escape === "n")
                    out += "\n";
                else if (escape === "r")
                    out += "\r";
                else if (escape === "t")
                    out += "\t";
                else if (escape === "u")
                    out += unicodeEscape();
                else
                    fail("invalid escape");
                from = at;
                continue;
            }
            if (c >= 0xd800 && c <= 0xdfff) {
                const next = text.charCodeAt(at + 1);
                if (c >= 0xdc00 || !(next >= 0xdc00 && next <= 0xdfff))
                    fail("lone surrogate in a string");
                at++;
            }
            at++;
        }
    }
    function array() {
        enter();
        const out = [];
        space();
        if (text[at] === "]") {
            at++;
            depth--;
            return out;
        }
        for (;;) {
            out.push(value());
            space();
            const c = text[at++];
            if (c === "]")
                break;
            if (c !== ",")
                fail("expected , or ]");
        }
        depth--;
        return out;
    }
    function object() {
        enter();
        const out = new Map();
        space();
        if (text[at] === "}") {
            at++;
            depth--;
            return out;
        }
        for (;;) {
            space();
            if (text[at] !== '"')
                fail("an object key must be a string");
            const key = string();
            space();
            if (text[at++] !== ":")
                fail("expected :");
            if (out.has(key)) {
                const again = repeated.get(out) ?? new Set();
                again.add(key);
                repeated.set(out, again);
            }
            out.set(key, value());
            space();
            const c = text[at++];
            if (c === "}")
                break;
            if (c !== ",")
                fail("expected , or }");
        }
        depth--;
        return out;
    }
    function value() {
        space();
        const c = text[at];
        if (c === "{")
            return object();
        if (c === "[")
            return array();
        if (c === '"')
            return string();
        if (c === "t")
            return literal("true", true);
        if (c === "f")
            return literal("false", false);
        if (c === "n")
            return literal("null", null);
        if (c === "-" || isDigit(c))
            return number();
        return fail("expected a value");
    }
    const out = value();
    space();
    if (at !== text.length)
        fail("trailing characters");
    return out;
}
export const isObject = (value) => value instanceof Map;
/** A field of an object; undefined for a missing field and for anything that is not an object. */
export const field = (value, name) => (value instanceof Map ? value.get(name) : undefined);
export const asString = (value) => (typeof value === "string" ? value : undefined);
/** The plain JavaScript value, for the parts of an answer that echo the input. */
export function toPlain(value) {
    if (value instanceof Num)
        return value.float;
    if (Array.isArray(value))
        return value.map(toPlain);
    if (value instanceof Map)
        return Object.fromEntries([...value].map(([key, item]) => [key, toPlain(item)]));
    return value;
}
//# sourceMappingURL=json.js.map