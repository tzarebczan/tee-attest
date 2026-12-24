// Just enough X.509 for the two vendor PKIs verified here: AMD's (RSA-4096 roots signing with
// RSASSA-PSS/SHA-384, P-384 leaves) and AWS Nitro's (P-384 throughout, ECDSA/SHA-384).
//
// Parsing is strict DER, written to accept exactly what the Rust engine's parser (x509-cert)
// accepts. A signature is checked over the certificate's own TBS bytes as received.

import { p384 } from "@noble/curves/nist.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { type BitString, DerError, type Element, Reader, TAG, bitStringOf, lengthBytes, oidBytes, oidText, readBoolean, readOid, readTime, signedOf, unsignedOf, validOid } from "./der.ts";
import { compareBytes, concatBytes, equalBytes, hexEncode } from "./encoding.ts";

const oid = (dotted: string): string => hexEncode(oidBytes(dotted));

const ID_EC_PUBLIC_KEY = oid("1.2.840.10045.2.1");
const SECP384R1 = oid("1.3.132.0.34");
const RSA_ENCRYPTION = oid("1.2.840.113549.1.1.1");
const ECDSA_WITH_SHA384 = oid("1.2.840.10045.4.3.3");
const RSASSA_PSS = oid("1.2.840.113549.1.1.10");
const BASIC_CONSTRAINTS = oid("2.5.29.19");
const KEY_USAGE = oid("2.5.29.15");
const COMMON_NAME = oid("2.5.4.3");

const PSS_SALT_LEN = 48;
const MAX_SERIAL_LEN = 21;

export type PublicKey = { kind: "p384"; point: Uint8Array } | { kind: "rsa"; spki: Uint8Array; size: number } | { kind: "other" };

interface Algorithm {
  /** The whole AlgorithmIdentifier as it stands in the certificate. */
  der: Uint8Array;
  oid: string;
  /** The parameters as one whole element, when there are any. */
  parameters?: { tag: number; value: Uint8Array };
}

interface Extension {
  oid: string;
  critical: boolean;
  value: Uint8Array;
}

interface Attribute {
  oid: Uint8Array;
  valueTag: number;
  value: Uint8Array;
  /** The value as one whole element. */
  valueDer: Uint8Array;
  der: Uint8Array;
}

interface Name {
  /** The name with the attributes of each set in DER order: two names are the same name when these bytes are. */
  der: Uint8Array;
  sets: Attribute[][];
}

function readAlgorithm(reader: Reader): Algorithm {
  const element = reader.take(TAG.sequence);
  const inner = reader.inside(element);
  const algorithm: Algorithm = { der: reader.raw(element), oid: hexEncode(readOid(inner)) };
  if (!inner.finished) {
    const parameters = inner.next();
    algorithm.parameters = { tag: parameters.tag, value: inner.value(parameters) };
  }
  inner.finish();
  return algorithm;
}

function readName(reader: Reader): Name {
  const sequence = reader.take(TAG.sequence);
  const sets: Attribute[][] = [];
  const encodedSets: Uint8Array[] = [];
  const rdns = reader.inside(sequence);
  while (!rdns.finished) {
    const set = rdns.inside(rdns.take(TAG.set));
    const attributes: Attribute[] = [];
    while (!set.finished) {
      const element = set.take(TAG.sequence);
      const attribute = set.inside(element);
      const type = readOid(attribute);
      const value = attribute.next();
      attribute.finish();
      attributes.push({ oid: type, valueTag: value.tag, value: attribute.value(value), valueDer: attribute.raw(value), der: set.raw(element) });
    }
    attributes.sort((a, b) => compareBytes(a.der, b.der));
    sets.push(attributes);
    const content = concatBytes(...attributes.map((a) => a.der));
    encodedSets.push(concatBytes(Uint8Array.from([TAG.set, ...lengthBytes(content.length)]), content));
  }
  const content = concatBytes(...encodedSets);
  return { der: concatBytes(Uint8Array.from([TAG.sequence, ...lengthBytes(content.length)]), content), sets };
}

/** A context-specific field that may be absent: present only when the next tag has this number. */
function contextField(reader: Reader, number: number): Element | undefined {
  const next = reader.peek();
  if (!next || next.cls !== 2 || next.number !== number) return undefined;
  return reader.next();
}

function readExtensions(reader: Reader, wrapper: Element): Extension[] {
  if (!wrapper.constructed) throw new DerError("the extensions field is not constructed");
  const outer = reader.inside(wrapper);
  const list = outer.inside(outer.take(TAG.sequence));
  outer.finish();
  const out: Extension[] = [];
  while (!list.finished) {
    const extension = list.inside(list.take(TAG.sequence));
    const id = hexEncode(readOid(extension));
    const critical = extension.peek()?.tag === TAG.boolean ? readBoolean(extension) : false;
    const value = extension.value(extension.take(TAG.octetString));
    extension.finish();
    out.push({ oid: id, critical, value });
  }
  return out;
}

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The text of a directory string, for the kinds the Rust name printer shows as text. */
function attributeText(attribute: Attribute): string | undefined {
  const bytes = attribute.value;
  switch (attribute.valueTag) {
    case TAG.printableString:
      return bytes.every((b) => (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || (b >= 0x30 && b <= 0x39) || " '()+,-./:=?".includes(String.fromCharCode(b))) ? String.fromCharCode(...bytes) : undefined;
    case TAG.ia5String:
    case TAG.teletexString:
      return bytes.every((b) => b < 0x80) ? String.fromCharCode(...bytes) : undefined;
    case TAG.utf8String:
      try {
        return decoder.decode(bytes);
      } catch {
        return undefined;
      }
    default:
      return undefined;
  }
}

/**
 * Whether the Rust name printer has a short name for this attribute type. It prints those as
 * `NAME=text` and every other type as `1.2.3=#hex`. Listed: the X.520 attribute types (2.5.4.*),
 * domainComponent, userid and emailAddress. The Rust table (const-oid's database) is larger;
 * a type missing here changes nothing unless its text holds ",CN=", see `subjectCn`.
 */
function hasShortName(type: Uint8Array): boolean {
  const dotted = oidText(type);
  const x520 = /^2\.5\.4\.(\d+)(\.1)?$/.exec(dotted);
  if (x520) {
    const n = Number(x520[1]);
    if (x520[2]) return [7, 8, 9, 10, 11, 16, 17, 18, 19, 20, 21, 23, 25].includes(n);
    return n <= 54 || n === 65 || n === 72;
  }
  return ["0.9.2342.19200300.100.1.25", "0.9.2342.19200300.100.1.1", "1.2.840.113549.1.9.1"].includes(dotted);
}

function printAttribute(attribute: Attribute): string {
  const text = attributeText(attribute);
  if (text === undefined || !hasShortName(attribute.oid)) return `${oidText(attribute.oid)}=#${hexEncode(attribute.valueDer)}`;
  const key = hexEncode(attribute.oid) === COMMON_NAME ? "CN" : "X";
  const chars = [...text];
  const escaped = chars.map((c, i) => {
    if (c === "#" && i === 0) return "\\#";
    if (c === " " && (i === 0 || i === chars.length - 1)) return "\\ ";
    if ('"+,;<>\\'.includes(c)) return `\\${c}`;
    const code = c.charCodeAt(0);
    if (code <= 0x1f || code === 0x7f) return `\\${code.toString(16).padStart(2, "0")}`;
    return c;
  });
  return `${key}=${escaped.join("")}`;
}

/** Rust's `str::trim`: Unicode White_Space, which is not quite JavaScript's. */
const trim = (text: string): string => text.replace(/^[\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g, "");

const P384_FIELD = p384.Point.Fp.ORDER;

/** The point as noble reads it. SEC1's compact form (tag 5) is the x coordinate of the point with the smaller y. */
function p384Point(point: Uint8Array): Uint8Array | undefined {
  if (point.length === 49 && point[0] === 5) {
    try {
      const even = p384.Point.fromBytes(concatBytes(Uint8Array.of(2), point.subarray(1)));
      const y = even.y;
      const other = P384_FIELD - y;
      return p384.Point.fromAffine({ x: even.x, y: y < other ? y : other }).toBytes(false);
    } catch {
      return undefined;
    }
  }
  const whole = (point.length === 97 && point[0] === 4) || (point.length === 49 && (point[0] === 2 || point[0] === 3));
  return whole ? point : undefined;
}

/** ECDSA P-384 over SHA-384 with the signature as r‖s (96 bytes). Any failure is false. */
export function verifyP384Raw(point: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== 96) return false;
  const key = p384Point(point);
  if (!key) return false;
  try {
    return p384.verify(signature, sha384(message), key, { prehash: false, lowS: false });
  } catch {
    return false;
  }
}

/** The same with the signature as DER `SEQUENCE { r, s }`, read strictly. */
export function verifyP384Der(point: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  const raw = new Uint8Array(96);
  try {
    const top = new Reader(signature);
    const inner = top.inside(top.take(TAG.sequence));
    top.finish();
    const r = unsignedOf(inner.value(inner.take(TAG.integer)));
    const s = unsignedOf(inner.value(inner.take(TAG.integer)));
    inner.finish();
    if (r.length > 48 || s.length > 48) return false;
    raw.set(r, 48 - r.length);
    raw.set(s, 96 - s.length);
  } catch {
    return false;
  }
  return verifyP384Raw(point, message, raw);
}

/**
 * The bytes of an RSA key the Rust engine accepts, or undefined: a strict `SEQUENCE { n, e }`
 * with an odd modulus of 1024 to 8192 bits and an odd exponent from 3 to 2^33 - 1 below it.
 */
function rsaModulusSize(key: Uint8Array): number | undefined {
  try {
    const top = new Reader(key);
    const inner = top.inside(top.take(TAG.sequence));
    top.finish();
    const n = unsignedOf(inner.value(inner.take(TAG.integer)));
    const e = unsignedOf(inner.value(inner.take(TAG.integer)));
    inner.finish();
    const bits = n[0] === 0 ? 0 : (n.length - 1) * 8 + (32 - Math.clz32(n[0]!));
    if (bits < 1024 || bits > 8192 || (n[n.length - 1]! & 1) === 0) return undefined;
    if (e.length > 5 || (e[e.length - 1]! & 1) === 0) return undefined;
    const exponent = e.reduce((value, byte) => value * 256 + byte, 0);
    if (exponent < 2 || exponent > 2 ** 33 - 1) return undefined;
    return Math.ceil(bits / 8);
  } catch {
    return undefined;
  }
}

async function verifyPss(key: { spki: Uint8Array; size: number }, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (signature.length !== key.size) return false;
  try {
    const imported = await crypto.subtle.importKey("spki", key.spki as BufferSource, { name: "RSA-PSS", hash: "SHA-384" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "RSA-PSS", saltLength: PSS_SALT_LEN }, imported, signature as BufferSource, message as BufferSource);
  } catch {
    return false;
  }
}

export class Cert {
  readonly der: Uint8Array;
  private readonly tbs: Uint8Array;
  private readonly signatureAlgorithm: Algorithm;
  private readonly signature: BitString;
  private readonly issuer: Name;
  private readonly subject: Name;
  private readonly notBefore: number;
  private readonly notAfter: number;
  private readonly spki: Uint8Array;
  private readonly keyAlgorithm: Algorithm;
  private readonly key: BitString;
  private readonly extensions: Extension[] | undefined;

  private constructor(der: Uint8Array) {
    const top = new Reader(der);
    const outer = top.inside(top.take(TAG.sequence));
    top.finish();
    const tbsElement = outer.take(TAG.sequence);
    this.signatureAlgorithm = readAlgorithm(outer);
    this.signature = bitStringOf(outer.value(outer.take(TAG.bitString)));
    outer.finish();

    const tbs = outer.inside(tbsElement);
    const version = contextField(tbs, 0);
    if (version) {
      if (!version.constructed) throw new DerError("the version field is not constructed");
      const inner = tbs.inside(version);
      const number = unsignedOf(inner.value(inner.take(TAG.integer)));
      inner.finish();
      if (number.length !== 1 || number[0]! > 2) throw new DerError("unknown certificate version");
    }
    if (signedOf(tbs.value(tbs.take(TAG.integer))).length > MAX_SERIAL_LEN) throw new DerError("the serial number is too long");
    // RFC 5280 §4.1.1.2: the algorithm named outside the signed part must be the one named
    // inside it, parameters included. Only the inner one is covered by the signature.
    if (!equalBytes(readAlgorithm(tbs).der, this.signatureAlgorithm.der)) {
      throw new DerError("the certificate names one signature algorithm outside its signed part and another inside");
    }
    this.issuer = readName(tbs);
    const validity = tbs.inside(tbs.take(TAG.sequence));
    this.notBefore = readTime(validity);
    this.notAfter = readTime(validity);
    validity.finish();
    this.subject = readName(tbs);
    const spkiElement = tbs.take(TAG.sequence);
    const spki = tbs.inside(spkiElement);
    this.keyAlgorithm = readAlgorithm(spki);
    this.key = bitStringOf(spki.value(spki.take(TAG.bitString)));
    spki.finish();
    for (const number of [1, 2]) {
      const uniqueId = contextField(tbs, number);
      if (!uniqueId) continue;
      if (uniqueId.constructed) throw new DerError("a unique identifier is constructed");
      bitStringOf(tbs.value(uniqueId));
    }
    const extensions = contextField(tbs, 3);
    this.extensions = extensions ? readExtensions(tbs, extensions) : undefined;
    tbs.finish();

    this.der = der;
    this.tbs = der.subarray(tbsElement.start, tbsElement.end);
    this.spki = der.subarray(spkiElement.start, spkiElement.end);
  }

  /** Parse one DER certificate. Throws DerError for anything the strict reader refuses. */
  static parse(der: Uint8Array): Cert {
    return new Cert(der);
  }

  static tryParse(der: Uint8Array): Cert | undefined {
    try {
      return new Cert(der);
    } catch (error) {
      if (error instanceof DerError) return undefined;
      throw error;
    }
  }

  derSha256Hex(): string {
    return hexEncode(sha256(this.der));
  }

  spkiSha256Hex(): string {
    return hexEncode(sha256(this.spki));
  }

  publicKey(): PublicKey {
    const { oid: algorithm, parameters } = this.keyAlgorithm;
    if (algorithm === ID_EC_PUBLIC_KEY) {
      const curve = parameters && parameters.tag === TAG.oid && validOid(parameters.value) ? hexEncode(parameters.value) : undefined;
      return curve === SECP384R1 && this.key.unused === 0 ? { kind: "p384", point: this.key.bytes } : { kind: "other" };
    }
    if (algorithm === RSA_ENCRYPTION && parameters && parameters.tag === TAG.null && parameters.value.length === 0 && this.key.unused === 0) {
      const size = rsaModulusSize(this.key.bytes);
      if (size !== undefined) return { kind: "rsa", spki: this.spki, size };
    }
    return { kind: "other" };
  }

  isP384(): boolean {
    return this.publicKey().kind === "p384";
  }

  isRsa(): boolean {
    return this.publicKey().kind === "rsa";
  }

  /** The subject's common name, found the way the Rust engine finds it: in the printed name, split on commas. */
  subjectCn(): string | undefined {
    const printed = [...this.subject.sets].reverse().map((set) => set.map(printAttribute).join("+")).join(",");
    for (const piece of printed.split(",")) {
      const trimmed = trim(piece);
      if (trimmed.startsWith("CN=")) return trimmed.slice(3);
    }
    return undefined;
  }

  isSelfIssued(): boolean {
    return equalBytes(this.subject.der, this.issuer.der);
  }

  issuedByName(issuer: Cert): boolean {
    return equalBytes(this.issuer.der, issuer.subject.der);
  }

  /** Why the certificate is not valid at `now` (Unix seconds), or undefined when it is. */
  invalidAt(now: bigint): string | undefined {
    if (now < BigInt(this.notBefore)) return `not valid before ${this.notBefore} (now ${now})`;
    if (now > BigInt(this.notAfter)) return `expired at ${this.notAfter} (now ${now})`;
    return undefined;
  }

  /** The one extension of this type, decoded by `read`. Undefined when absent; throws when it is there twice or does not decode. */
  private single<T>(type: string, read: (reader: Reader) => T): T | undefined {
    const found = (this.extensions ?? []).filter((e) => e.oid === type);
    if (found.length === 0) return undefined;
    if (found.length > 1) throw new DerError("an extension appears twice");
    const reader = new Reader(found[0]!.value);
    const value = read(reader);
    reader.finish();
    return value;
  }

  /**
   * `null` when this is not a CA certificate; otherwise its path length limit, `undefined` for none.
   * A CA has basicConstraints with cA set and, when it has a keyUsage, keyCertSign in it.
   */
  caPathLen(): number | undefined | null {
    try {
      const constraints = this.single(BASIC_CONSTRAINTS, (reader) => {
        const inner = reader.inside(reader.take(TAG.sequence));
        const ca = inner.peek()?.tag === TAG.boolean ? readBoolean(inner) : false;
        let pathLen: number | undefined;
        if (!inner.finished) {
          const number = unsignedOf(inner.value(inner.take(TAG.integer)));
          if (number.length !== 1) throw new DerError("a path length does not fit one byte");
          pathLen = number[0]!;
        }
        inner.finish();
        return { ca, pathLen };
      });
      if (!constraints?.ca) return null;
      const usage = this.single(KEY_USAGE, (reader) => {
        const bits = bitStringOf(reader.value(reader.take(TAG.bitString)));
        const length = bits.bytes.length * 8 - bits.unused;
        if (length > 16) throw new DerError("a key usage is longer than 16 bits");
        return { certSign: length > 5 && (bits.bytes[0]! & 0x04) !== 0 };
      });
      if (usage && !usage.certSign) return null;
      return constraints.pathLen;
    } catch (error) {
      if (error instanceof DerError) return null;
      throw error;
    }
  }

  /** A critical extension that is neither basicConstraints nor keyUsage (RFC 5280 §4.2: such a certificate is rejected). */
  unknownCriticalExtension(): string | undefined {
    const unknown = (this.extensions ?? []).find((e) => e.critical && e.oid !== BASIC_CONSTRAINTS && e.oid !== KEY_USAGE);
    return unknown ? oidText(new Uint8Array((unknown.oid.match(/../g) ?? []).map((byte) => Number.parseInt(byte, 16)))) : undefined;
  }

  /** The value of the first extension of this type (dotted OID). */
  extension(dotted: string): Uint8Array | undefined {
    const type = oid(dotted);
    return (this.extensions ?? []).find((e) => e.oid === type)?.value;
  }

  /** Why this certificate's signature by `issuer` does not hold, or undefined when it does. */
  async notSignedBy(issuer: Cert): Promise<string | undefined> {
    if (this.signature.unused !== 0) return "the signature is not a whole number of bytes";
    const key = issuer.publicKey();
    const algorithm = this.signatureAlgorithm.oid;
    if (algorithm === ECDSA_WITH_SHA384 && key.kind === "p384") {
      return verifyP384Der(key.point, this.tbs, this.signature.bytes) ? undefined : "the ECDSA signature does not verify";
    }
    if (algorithm === RSASSA_PSS && key.kind === "rsa") {
      return (await verifyPss(key, this.tbs, this.signature.bytes)) ? undefined : "the RSASSA-PSS signature does not verify";
    }
    return "a signature algorithm or issuer key not accepted here";
  }
}

/** A DER INTEGER from 0 to 255 in its one form, as AMD writes a security patch level. */
export function derSmallInteger(value: Uint8Array): number | undefined {
  if (value.length === 3 && value[0] === 0x02 && value[1] === 0x01 && value[2]! < 0x80) return value[2];
  if (value.length === 4 && value[0] === 0x02 && value[1] === 0x02 && value[2] === 0x00 && value[3]! >= 0x80) return value[3];
  return undefined;
}

const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** A short DER string (IA5String, UTF8String or PrintableString) as text. */
export function derText(value: Uint8Array): string | undefined {
  const [tag, length] = value;
  if (tag === undefined || length === undefined || (tag !== 0x16 && tag !== 0x0c && tag !== 0x13)) return undefined;
  if (length >= 0x80 || length !== value.length - 2) return undefined;
  try {
    return strictUtf8.decode(value.subarray(2));
  } catch {
    return undefined;
  }
}
