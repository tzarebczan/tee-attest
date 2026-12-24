// A strict DER reader: the subset X.509 certificates and ECDSA signatures use.
//
// It refuses what the Rust engine's reader (the `der` crate) refuses: indefinite and overlong
// lengths, unknown universal tags, values that run past their container, trailing bytes.

export class DerError extends Error {}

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

export const TAG = {
  boolean: 0x01,
  integer: 0x02,
  bitString: 0x03,
  octetString: 0x04,
  null: 0x05,
  oid: 0x06,
  utf8String: 0x0c,
  printableString: 0x13,
  teletexString: 0x14,
  ia5String: 0x16,
  utcTime: 0x17,
  generalizedTime: 0x18,
  sequence: 0x30,
  set: 0x31,
} as const;

const UNIVERSAL = new Set([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x09, 0x0a, 0x0c, 0x0d, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1e, 0x30, 0x31]);

function header(bytes: Uint8Array, start: number, limit: number): Element {
  let at = start;
  const byte = (): number => {
    if (at >= limit) throw new DerError("truncated DER");
    return bytes[at++]!;
  };
  const tag = byte();
  const cls = tag >> 6;
  let number = tag & 0x1f;
  if (cls === 0) {
    if (!UNIVERSAL.has(tag)) throw new DerError("unknown DER tag");
  } else if (number === 0x1f) {
    number = 0;
    let ended = false;
    for (let i = 0; i < 5 && !ended; i++) {
      const next = byte();
      number = (number | (next & 0x7f)) >>> 0;
      if ((next & 0x80) === 0) {
        if (number < 0x1f) throw new DerError("invalid DER tag number");
        ended = true;
      } else {
        if (i === 0 && number === 0) throw new DerError("invalid DER tag number");
        if (Math.clz32(number) < 7) throw new DerError("invalid DER tag number");
        number = (number << 7) >>> 0;
      }
    }
    if (!ended) throw new DerError("invalid DER tag number");
  }
  const first = byte();
  let length = first;
  if (first >= 0x80) {
    if (first === 0x80 || first > 0x84) throw new DerError("unsupported DER length");
    length = 0;
    for (let i = 0; i < first - 0x80; i++) length = length * 256 + byte();
    const shortest = length < 0x80 ? 0 : length <= 0xff ? 0x81 : length <= 0xffff ? 0x82 : length <= 0xffffff ? 0x83 : 0x84;
    if (shortest !== first) throw new DerError("a DER length is not in its shortest form");
  }
  if (length > limit - at) throw new DerError("truncated DER");
  return { tag, cls, constructed: (tag & 0x20) !== 0, number, start, valueStart: at, end: at + length };
}

export class Reader {
  readonly bytes: Uint8Array;
  readonly end: number;
  at: number;

  constructor(bytes: Uint8Array, at = 0, end = bytes.length) {
    this.bytes = bytes;
    this.at = at;
    this.end = end;
  }

  get finished(): boolean {
    return this.at >= this.end;
  }

  /** The next element's header, not consumed. Undefined at the end. */
  peek(): Element | undefined {
    return this.finished ? undefined : header(this.bytes, this.at, this.end);
  }

  /** The next element, whatever its tag. */
  next(): Element {
    const element = header(this.bytes, this.at, this.end);
    this.at = element.end;
    return element;
  }

  /** The next element, which must have this one-octet tag. */
  take(tag: number): Element {
    const element = this.next();
    if (element.tag !== tag) throw new DerError(`expected DER tag 0x${tag.toString(16)}, found 0x${element.tag.toString(16)}`);
    return element;
  }

  inside(element: Element): Reader {
    return new Reader(this.bytes, element.valueStart, element.end);
  }

  value(element: Element): Uint8Array {
    return this.bytes.subarray(element.valueStart, element.end);
  }

  raw(element: Element): Uint8Array {
    return this.bytes.subarray(element.start, element.end);
  }

  /** Nothing may follow the last element read. */
  finish(): void {
    if (!this.finished) throw new DerError("trailing bytes in DER");
  }
}

/** Whether these are the content bytes of an OBJECT IDENTIFIER the Rust reader keeps (at most 39 bytes, arcs within 32 bits). */
export function validOid(value: Uint8Array): boolean {
  if (value.length === 0 || value.length > 39 || value[0]! >= 120) return false;
  let arc = 0;
  let open = false;
  for (let i = 1; i < value.length; i++) {
    arc = arc * 128 + (value[i]! & 0x7f);
    if (arc > 0xffff_ffff) return false;
    open = (value[i]! & 0x80) !== 0;
    if (!open) arc = 0;
  }
  return !open;
}

/** The content bytes of a dotted OBJECT IDENTIFIER. */
export function oidBytes(dotted: string): Uint8Array {
  const arcs = dotted.split(".").map(Number);
  const out = [arcs[0]! * 40 + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    const chunk = [arc & 0x7f];
    for (let rest = Math.floor(arc / 128); rest > 0; rest = Math.floor(rest / 128)) chunk.unshift((rest & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return Uint8Array.from(out);
}

/** A dotted OBJECT IDENTIFIER from valid content bytes. */
export function oidText(value: Uint8Array): string {
  const arcs = [Math.floor(value[0]! / 40), value[0]! % 40];
  let arc = 0;
  for (let i = 1; i < value.length; i++) {
    arc = arc * 128 + (value[i]! & 0x7f);
    if ((value[i]! & 0x80) === 0) {
      arcs.push(arc);
      arc = 0;
    }
  }
  return arcs.join(".");
}

export function readOid(reader: Reader): Uint8Array {
  const value = reader.value(reader.take(TAG.oid));
  if (!validOid(value)) throw new DerError("invalid OBJECT IDENTIFIER");
  return value;
}

export function readBoolean(reader: Reader): boolean {
  const value = reader.value(reader.take(TAG.boolean));
  if (value.length !== 1 || (value[0] !== 0 && value[0] !== 0xff)) throw new DerError("invalid BOOLEAN");
  return value[0] === 0xff;
}

export interface BitString {
  unused: number;
  bytes: Uint8Array;
}

export function bitStringOf(value: Uint8Array): BitString {
  if (value.length === 0 || value[0]! > 7 || (value[0] !== 0 && value.length === 1)) throw new DerError("invalid BIT STRING");
  return { unused: value[0]!, bytes: value.subarray(1) };
}

/** The magnitude of a non-negative INTEGER in its one DER form. */
export function unsignedOf(value: Uint8Array): Uint8Array {
  if (value.length === 0 || value[0]! >= 0x80) throw new DerError("not a non-negative INTEGER");
  if (value.length > 1 && value[0] === 0) {
    if (value[1]! < 0x80) throw new DerError("an INTEGER is not in its shortest form");
    return value.subarray(1);
  }
  return value;
}

/** The content of a signed INTEGER, which must be in its one DER form. */
export function signedOf(value: Uint8Array): Uint8Array {
  if (value.length === 0) throw new DerError("an INTEGER is empty");
  if (value.length > 1 && ((value[0] === 0 && value[1]! < 0x80) || (value[0] === 0xff && value[1]! >= 0x80))) throw new DerError("an INTEGER is not in its shortest form");
  return value;
}

const digits = (value: Uint8Array, at: number, count: number): number => {
  let out = 0;
  for (let i = at; i < at + count; i++) {
    const digit = value[i]! - 0x30;
    if (digit < 0 || digit > 9) throw new DerError("a time has a character that is not a digit");
    out = out * 10 + digit;
  }
  return out;
};

/** UTCTime or GeneralizedTime, whole seconds and Z only, as Unix seconds. */
export function readTime(reader: Reader): number {
  const element = reader.next();
  const value = reader.value(element);
  let year: number;
  let at: number;
  if (element.tag === TAG.utcTime && value.length === 13) {
    const short = digits(value, 0, 2);
    year = short >= 50 ? 1900 + short : 2000 + short;
    at = 2;
  } else if (element.tag === TAG.generalizedTime && value.length === 15) {
    year = digits(value, 0, 4);
    at = 4;
  } else throw new DerError("not a UTCTime or GeneralizedTime");
  if (value[value.length - 1] !== 0x5a) throw new DerError("a time does not end in Z");
  const [month, day, hour, minute, second] = [0, 2, 4, 6, 8].map((offset) => digits(value, at + offset, 2)) as [number, number, number, number, number];
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const monthDays = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  if (year < 1970 || monthDays === undefined || day < 1 || day > monthDays || hour > 23 || minute > 59 || second > 59) throw new DerError("a time is out of range");
  return Date.UTC(year, month - 1, day, hour, minute, second) / 1000;
}

/** A DER length header for re-encoding a value of this many bytes. */
export function lengthBytes(length: number): number[] {
  if (length < 0x80) return [length];
  if (length <= 0xff) return [0x81, length];
  if (length <= 0xffff) return [0x82, length >> 8, length & 0xff];
  return [0x83, length >> 16, (length >> 8) & 0xff, length & 0xff];
}
