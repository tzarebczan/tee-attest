// A strict CBOR decoder for COSE_Sign1 and the Nitro attestation document (RFC 8949).
//
// Only the outer Nitro payload map may use an indefinite length. No floats, duplicate
// map keys or trailing bytes. Depth and item count are bounded.
export class CborError extends Error {
}
const MAX_DEPTH = 8;
const MAX_ITEMS = 4096;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
function same(a, b) {
    if (a.kind !== b.kind)
        return false;
    switch (a.kind) {
        case "uint":
        case "nint":
        case "text":
        case "bool":
            return a.value === b.value;
        case "bytes": {
            const other = b.value;
            return a.value.length === other.length && a.value.every((byte, i) => byte === other[i]);
        }
        case "array": {
            const other = b.value;
            return a.value.length === other.length && a.value.every((item, i) => same(item, other[i]));
        }
        case "map": {
            const other = b.value;
            return a.value.length === other.length && a.value.every(([key, value], i) => same(key, other[i][0]) && same(value, other[i][1]));
        }
        case "tag":
            return a.tag === b.tag && same(a.value, b.value);
        case "null":
            return true;
    }
}
export function decode(bytes) {
    return decodeOne(bytes, false);
}
export function decodeNitroPayload(bytes) {
    return decodeOne(bytes, true);
}
function decodeOne(bytes, nitroPayload) {
    let at = 0;
    let items = 0;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const take = (n) => {
        if (n > bytes.length - at)
            throw new CborError("truncated CBOR");
        const start = at;
        at += n;
        return start;
    };
    const argument = (info) => {
        if (info <= 23)
            return BigInt(info);
        if (info === 24)
            return BigInt(bytes[take(1)]);
        if (info === 25)
            return BigInt(view.getUint16(take(2)));
        if (info === 26)
            return BigInt(view.getUint32(take(4)));
        if (info === 27)
            return view.getBigUint64(take(8));
        if (info === 31)
            throw new CborError("indefinite-length CBOR is not accepted");
        throw new CborError("reserved CBOR additional information");
    };
    /** Every item takes at least one byte, so a length beyond the input is malformed. */
    const length = (info) => {
        const n = argument(info);
        if (n > BigInt(bytes.length - at))
            throw new CborError("CBOR length beyond the input");
        return Number(n);
    };
    function item(depth) {
        if (depth > MAX_DEPTH)
            throw new CborError("CBOR nested too deeply");
        items += 1;
        if (items > MAX_ITEMS)
            throw new CborError("too many CBOR items");
        const head = bytes[take(1)];
        const major = head >> 5;
        const info = head & 0x1f;
        switch (major) {
            case 0:
                return { kind: "uint", value: argument(info) };
            case 1:
                return { kind: "nint", value: argument(info) };
            case 2: {
                const n = length(info);
                const start = take(n);
                return { kind: "bytes", value: bytes.slice(start, start + n) };
            }
            case 3: {
                const n = length(info);
                const start = take(n);
                try {
                    return { kind: "text", value: utf8.decode(bytes.subarray(start, start + n)) };
                }
                catch {
                    throw new CborError("CBOR text is not UTF-8");
                }
            }
            case 4: {
                const n = length(info);
                const out = [];
                for (let i = 0; i < n; i++)
                    out.push(item(depth + 1));
                return { kind: "array", value: out };
            }
            case 5: {
                const count = nitroPayload && depth === 0 && info === 31 ? undefined : length(info);
                const out = [];
                while (count === undefined || out.length < count) {
                    // A break ends the map only where the next key would start.
                    if (count === undefined && bytes[at] === 0xff) {
                        at++;
                        break;
                    }
                    const key = item(depth + 1);
                    if (out.some(([k]) => same(k, key)))
                        throw new CborError("duplicate CBOR map key");
                    out.push([key, item(depth + 1)]);
                }
                return { kind: "map", value: out };
            }
            case 6: {
                const tag = argument(info);
                return { kind: "tag", tag, value: item(depth + 1) };
            }
            default:
                if (info === 20)
                    return { kind: "bool", value: false };
                if (info === 21)
                    return { kind: "bool", value: true };
                if (info === 22)
                    return { kind: "null" };
                throw new CborError("CBOR floats and other simple values are not accepted");
        }
    }
    const out = item(0);
    if (at !== bytes.length)
        throw new CborError("trailing bytes after the CBOR item");
    return out;
}
/** The value under a text key of a map. */
export function get(map, key) {
    if (map.kind !== "map")
        return undefined;
    return map.value.find(([k]) => k.kind === "text" && k.value === key)?.[1];
}
/** The value under an unsigned integer key of a map. */
export function getInt(map, key) {
    if (map.kind !== "map")
        return undefined;
    return map.value.find(([k]) => k.kind === "uint" && k.value === key)?.[1];
}
/** The header of a byte string of this length. */
export function bytesHeader(length) {
    if (length <= 23)
        return Uint8Array.of(0x40 | length);
    if (length <= 0xff)
        return Uint8Array.of(0x58, length);
    if (length <= 0xffff)
        return Uint8Array.of(0x59, length >> 8, length & 0xff);
    return Uint8Array.of(0x5a, (length >>> 24) & 0xff, (length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff);
}
//# sourceMappingURL=cbor.js.map