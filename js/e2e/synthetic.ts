// Synthetic attestation evidence for the shared universal vectors (spec/UNIVERSAL.md §12).
//
// Builds X.509 chains, AMD SEV-SNP reports, AWS Nitro documents and Intel TDX quotes that are
// real in format and signed with throwaway keys made here. Nothing in this file comes from the
// verifiers it tests: it writes DER and CBOR by hand and signs with node:crypto (OpenSSL).

import { constants, createHash, generateKeyPairSync, sign as nodeSign, X509Certificate, type KeyObject } from "node:crypto";

export const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
export const unhex = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, "hex"));
export const cat = (...parts: Uint8Array[]): Uint8Array => new Uint8Array(Buffer.concat(parts));
export const ascii = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, "utf8"));
export const sha256 = (bytes: Uint8Array): Uint8Array => new Uint8Array(createHash("sha256").update(bytes).digest());
export const sha512 = (bytes: Uint8Array): Uint8Array => new Uint8Array(createHash("sha512").update(bytes).digest());
export const filled = (length: number, byte: number): Uint8Array => new Uint8Array(length).fill(byte);
export const base64 = (bytes: Uint8Array): string => `base64:${Buffer.from(bytes).toString("base64")}`;
export const pem = (der: Uint8Array): string => `-----BEGIN CERTIFICATE-----\n${Buffer.from(der).toString("base64").replace(/(.{64})/g, "$1\n").trimEnd()}\n-----END CERTIFICATE-----\n`;

// ---------- DER ----------

export function tlv(tag: number, ...content: Uint8Array[]): Uint8Array {
  const body = cat(...content);
  const n = body.length;
  const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 0xff] : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff];
  return cat(new Uint8Array([tag, ...length]), body);
}
export const seq = (...content: Uint8Array[]) => tlv(0x30, ...content);
export const set = (...content: Uint8Array[]) => tlv(0x31, ...content);
export const octets = (bytes: Uint8Array) => tlv(0x04, bytes);
export const bits = (bytes: Uint8Array, unused = 0) => tlv(0x03, new Uint8Array([unused]), bytes);
export const utf8 = (text: string) => tlv(0x0c, ascii(text));
export const printable = (text: string) => tlv(0x13, ascii(text));
export const ia5 = (text: string) => tlv(0x16, ascii(text));
export const bool = (value: boolean) => tlv(0x01, new Uint8Array([value ? 0xff : 0]));
export const derNull = () => tlv(0x05);
export const explicit = (n: number, ...content: Uint8Array[]) => tlv(0xa0 | n, ...content);

export function int(value: number | bigint): Uint8Array {
  let v = BigInt(value);
  const bytes: number[] = [];
  do {
    bytes.unshift(Number(v & 0xffn));
    v >>= 8n;
  } while (v > 0n);
  if (bytes[0]! & 0x80) bytes.unshift(0);
  return tlv(0x02, new Uint8Array(bytes));
}

export function oid(dotted: string): Uint8Array {
  const arcs = dotted.split(".").map(Number);
  const bytes = [arcs[0]! * 40 + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    const chunk = [arc & 0x7f];
    for (let rest = arc >> 7; rest > 0; rest >>= 7) chunk.unshift((rest & 0x7f) | 0x80);
    bytes.push(...chunk);
  }
  return tlv(0x06, new Uint8Array(bytes));
}

/** UTCTime before 2050, GeneralizedTime from then on (RFC 5280 §4.1.2.5). */
export function time(unixSeconds: number): Uint8Array {
  const iso = new Date(unixSeconds * 1000).toISOString();
  const digits = iso.replace(/[-:T]/g, "").slice(0, 14);
  return Number(iso.slice(0, 4)) < 2050 ? tlv(0x17, ascii(`${digits.slice(2)}Z`)) : tlv(0x18, ascii(`${digits}Z`));
}

const ATTRIBUTE = { C: "2.5.4.6", ST: "2.5.4.8", L: "2.5.4.7", O: "2.5.4.10", OU: "2.5.4.11", CN: "2.5.4.3" } as const;
export type NameParts = [keyof typeof ATTRIBUTE, string][];
export const name = (parts: NameParts) => seq(...parts.map(([key, value]) => set(seq(oid(ATTRIBUTE[key]), key === "C" ? printable(value) : utf8(value)))));

// ---------- X.509 ----------

export type Extension = { oid: string; value: Uint8Array; critical?: boolean };
export type SignatureKind = "rsa-pss-sha384" | "ecdsa-sha384" | "ecdsa-sha256";
export type Issuer = { key: KeyObject; kind: SignatureKind; name: Uint8Array };

const SHA384 = "2.16.840.1.101.3.4.2.2";
const sha384Id = () => seq(oid(SHA384), derNull());
/** RSASSA-PSS with SHA-384, MGF1-SHA-384 and the given salt length. AMD's ARK and ASK sign with salt 48. */
export const pssAlgorithm = (salt = 48) =>
  seq(oid("1.2.840.113549.1.1.10"), seq(explicit(0, sha384Id()), explicit(1, seq(oid("1.2.840.113549.1.1.8"), sha384Id())), explicit(2, int(salt)), explicit(3, int(1))));
export function signatureAlgorithm(kind: SignatureKind): Uint8Array {
  if (kind === "ecdsa-sha384") return seq(oid("1.2.840.10045.4.3.3"));
  if (kind === "ecdsa-sha256") return seq(oid("1.2.840.10045.4.3.2"));
  return pssAlgorithm();
}

export function signWith(key: KeyObject, kind: SignatureKind, message: Uint8Array): Uint8Array {
  if (kind === "ecdsa-sha384") return new Uint8Array(nodeSign("sha384", message, { key, dsaEncoding: "der" }));
  if (kind === "ecdsa-sha256") return new Uint8Array(nodeSign("sha256", message, { key, dsaEncoding: "der" }));
  return new Uint8Array(nodeSign("sha384", message, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 }));
}

export const basicConstraints = (ca: boolean, pathLength?: number): Extension => ({
  oid: "2.5.29.19",
  critical: true,
  value: seq(...(ca ? [bool(true)] : []), ...(pathLength === undefined ? [] : [int(pathLength)])),
});
export const keyUsageCertSign = (): Extension => ({ oid: "2.5.29.15", critical: true, value: bits(new Uint8Array([0x06]), 1) });
export const keyUsageDigitalSignature = (): Extension => ({ oid: "2.5.29.15", critical: true, value: bits(new Uint8Array([0x80]), 7) });
export const caExtensions = (pathLength?: number): Extension[] => [basicConstraints(true, pathLength), keyUsageCertSign()];

/** `outerAlgorithm`: the algorithm written outside the signed part, when it is to differ from the one inside (RFC 5280 says it must not). */
export function certificate(o: { serial: number; issuer: Issuer; subject: Uint8Array; publicKey: KeyObject; notBefore: number; notAfter: number; extensions?: Extension[]; outerAlgorithm?: Uint8Array }): Uint8Array {
  const algorithm = signatureAlgorithm(o.issuer.kind);
  const extensions = (o.extensions ?? []).map((e) => seq(oid(e.oid), ...(e.critical ? [bool(true)] : []), octets(e.value)));
  const tbs = seq(
    explicit(0, int(2)),
    int(o.serial),
    algorithm,
    o.issuer.name,
    seq(time(o.notBefore), time(o.notAfter)),
    o.subject,
    new Uint8Array(o.publicKey.export({ type: "spki", format: "der" })),
    ...(extensions.length > 0 ? [explicit(3, seq(...extensions))] : []),
  );
  return seq(tbs, o.outerAlgorithm ?? algorithm, bits(signWith(o.issuer.key, o.issuer.kind, tbs)));
}

export const spkiSha256 = (publicKey: KeyObject): string => hex(sha256(new Uint8Array(publicKey.export({ type: "spki", format: "der" }))));

export type Authority = Issuer & { der: Uint8Array; publicKey: KeyObject };
export type Validity = { notBefore: number; notAfter: number };

function rsaKey() {
  return generateKeyPairSync("rsa", { modulusLength: 4096 });
}
function p384Key() {
  return generateKeyPairSync("ec", { namedCurve: "P-384" });
}

// ---------- AMD SEV-SNP ----------

export type Product = "Milan" | "Genoa" | "Turin";
export type Tcb = { bootloader: number; tee: number; snp: number; microcode: number; fmc?: number };
const FIXTURE = "tee-attest synthetic test fixture";
const amdName = (cn: string): Uint8Array => name([["OU", "Engineering"], ["C", "US"], ["O", FIXTURE], ["CN", cn]]);

const AMD = "1.3.6.1.4.1.3704.1";
export const GUID = { vcek: "63da758d-e664-4564-adc5-f4b93be8accd", vlek: "a8074bc2-a25a-483e-aae6-39c045a0b8a1", ask: "4ab7b379-bbac-4fe4-a02f-05aef327c782", ark: "c0b406a4-a803-4952-9743-3fb6014cd0ae" } as const;

/** A root and two intermediates shaped like AMD's: RSA-4096, RSASSA-PSS/SHA-384, `ARK-<product>`. */
export function amdAuthorities(product: Product, validity: Validity, o: { askIsCa?: boolean; askSignedBy?: KeyObject } = {}) {
  const arkKeys = rsaKey();
  const ark: Authority = { key: arkKeys.privateKey, publicKey: arkKeys.publicKey, kind: "rsa-pss-sha384", name: amdName(`ARK-${product}`), der: new Uint8Array() };
  ark.der = certificate({ serial: 0x10001, issuer: ark, subject: ark.name, publicKey: ark.publicKey, ...validity, extensions: caExtensions() });
  const intermediate = (cn: string, serial: number): Authority => {
    const keys = rsaKey();
    const signer = o.askSignedBy ? { ...ark, key: o.askSignedBy } : ark;
    const der = certificate({ serial, issuer: signer, subject: amdName(cn), publicKey: keys.publicKey, ...validity, extensions: o.askIsCa === false ? [keyUsageDigitalSignature()] : caExtensions(0) });
    return { key: keys.privateKey, publicKey: keys.publicKey, kind: "rsa-pss-sha384", name: amdName(cn), der };
  };
  return { product, ark, ask: intermediate(`SEV-${product}`, 0x10002), asvk: intermediate(`SEV-VLEK-${product}`, 0x10003) };
}

function splExtensions(product: Product, tcb: Tcb): Extension[] {
  const spl = (arc: number, value: number): Extension => ({ oid: `${AMD}.3.${arc}`, value: int(value) });
  return [
    { oid: `${AMD}.1`, value: int(product === "Turin" ? 1 : 0) },
    { oid: `${AMD}.2`, value: ia5(`${product}-B0`) },
    spl(1, tcb.bootloader),
    spl(2, tcb.tee),
    spl(3, tcb.snp),
    ...(product === "Turin" ? [] : [spl(4, 0), spl(5, 0), spl(6, 0), spl(7, 0)]),
    spl(8, tcb.microcode),
    ...(product === "Turin" ? [spl(9, tcb.fmc ?? 0)] : []),
  ];
}

/** A VCEK certificate for one chip at one TCB. `hwId` is the chip id (8 bytes on Turin). */
export function vcekCertificate(issuer: Issuer, product: Product, tcb: Tcb, hwId: Uint8Array, validity: Validity, extra: Extension[] = [], outerAlgorithm?: Uint8Array) {
  const keys = p384Key();
  const der = certificate({ serial: 0, issuer, subject: amdName("SEV-VCEK"), publicKey: keys.publicKey, ...validity, extensions: [...splExtensions(product, tcb), { oid: `${AMD}.4`, value: hwId }, ...extra], outerAlgorithm });
  return { key: keys.privateKey, publicKey: keys.publicKey, der };
}

/** A VLEK certificate: no chip id, a cloud provider id instead. */
export function vlekCertificate(issuer: Issuer, product: Product, tcb: Tcb, validity: Validity, cspId = "synthetic-csp") {
  const keys = p384Key();
  const der = certificate({ serial: 0, issuer, subject: amdName("SEV-VLEK"), publicKey: keys.publicKey, ...validity, extensions: [...splExtensions(product, tcb), { oid: `${AMD}.5`, value: ia5(cspId) }] });
  return { key: keys.privateKey, publicKey: keys.publicKey, der };
}

export function tcbBytes(product: Product, tcb: Tcb): Uint8Array {
  return product === "Turin"
    ? new Uint8Array([tcb.fmc ?? 0, tcb.bootloader, tcb.tee, tcb.snp, 0, 0, 0, tcb.microcode])
    : new Uint8Array([tcb.bootloader, tcb.tee, 0, 0, 0, 0, tcb.snp, tcb.microcode]);
}

export const SNP_POLICY = { base: 0x30000n, migrateMa: 1n << 18n, debug: 1n << 19n, singleSocket: 1n << 20n, reservedOne: 1n << 17n } as const;

export type SnpReportFields = {
  version: number;
  guestSvn?: number;
  policy?: bigint;
  familyId?: Uint8Array;
  imageId?: Uint8Array;
  vmpl?: number;
  signatureAlgo?: number;
  platformInfo?: bigint;
  /** SIGNING_KEY: 0 VCEK, 1 VLEK, 7 none. */
  signingKey?: number;
  reportData: Uint8Array;
  measurement?: Uint8Array;
  hostData?: Uint8Array;
  idKeyDigest?: Uint8Array;
  authorKeyDigest?: Uint8Array;
  reportId?: Uint8Array;
  tcb: Uint8Array;
  cpuid?: [family: number, model: number, stepping: number];
  chipId: Uint8Array;
};

/** The 0x2A0 signed bytes of an ATTESTATION_REPORT (SEV-SNP ABI, table "ATTESTATION_REPORT"). */
export function snpReportBody(f: SnpReportFields): Uint8Array {
  const body = new Uint8Array(0x2a0);
  const view = new DataView(body.buffer);
  const put = (at: number, bytes: Uint8Array | undefined, length: number) => {
    if (bytes && bytes.length > length) throw new Error(`field at ${at} is longer than ${length}`);
    if (bytes) body.set(bytes, at);
  };
  view.setUint32(0x000, f.version, true);
  view.setUint32(0x004, f.guestSvn ?? 0, true);
  view.setBigUint64(0x008, f.policy ?? SNP_POLICY.base, true);
  put(0x010, f.familyId, 16);
  put(0x020, f.imageId, 16);
  view.setUint32(0x030, f.vmpl ?? 0, true);
  view.setUint32(0x034, f.signatureAlgo ?? 1, true);
  put(0x038, f.tcb, 8);
  view.setBigUint64(0x040, f.platformInfo ?? 1n, true);
  view.setUint32(0x048, (f.signingKey ?? 0) << 2, true);
  put(0x050, f.reportData, 64);
  put(0x090, f.measurement ?? filled(48, 0xa1), 48);
  put(0x0c0, f.hostData, 32);
  put(0x0e0, f.idKeyDigest, 48);
  put(0x110, f.authorKeyDigest, 48);
  put(0x140, f.reportId ?? filled(32, 0x1d), 32);
  body.fill(0xff, 0x160, 0x180);
  put(0x180, f.tcb, 8);
  if (f.cpuid && f.version >= 3) body.set(f.cpuid, 0x188);
  put(0x1a0, f.chipId, 64);
  put(0x1e0, f.tcb, 8);
  put(0x1f0, f.tcb, 8);
  return body;
}

/** Sign a report body the way the AMD firmware does: ECDSA P-384/SHA-384, r and s as 72-byte little-endian. */
export function snpSign(body: Uint8Array, key: KeyObject): Uint8Array {
  const rs = new Uint8Array(nodeSign("sha384", body, { key, dsaEncoding: "ieee-p1363" }));
  const report = new Uint8Array(0x4a0);
  report.set(body, 0);
  report.set(rs.slice(0, 48).reverse(), 0x2a0);
  report.set(rs.slice(48, 96).reverse(), 0x2a0 + 72);
  return report;
}

/** A GHCB certificate table, as Linux returns it beside a report (`auxblob`). */
export function certTable(entries: { guid: string; data: Uint8Array }[]): Uint8Array {
  const guidBytes = (guid: string): Uint8Array => {
    const [a, b, c, d, e] = guid.split("-").map((part) => unhex(part)) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array, Uint8Array];
    return cat(a.reverse(), b.reverse(), c.reverse(), d, e);
  };
  const header = new Uint8Array((entries.length + 1) * 24);
  const view = new DataView(header.buffer);
  let offset = header.length;
  entries.forEach((entry, i) => {
    header.set(guidBytes(entry.guid), i * 24);
    view.setUint32(i * 24 + 16, offset, true);
    view.setUint32(i * 24 + 20, entry.data.length, true);
    offset += entry.data.length;
  });
  return cat(header, ...entries.map((entry) => entry.data));
}

// ---------- CBOR ----------

export type CborValue = number | bigint | string | Uint8Array | null | CborValue[] | Map<CborValue, CborValue> | { tag: number; value: CborValue };

function head(major: number, argument: number | bigint): Uint8Array {
  const n = BigInt(argument);
  const m = major << 5;
  if (n < 24n) return new Uint8Array([m | Number(n)]);
  if (n < 0x100n) return new Uint8Array([m | 24, Number(n)]);
  if (n < 0x10000n) return new Uint8Array([m | 25, Number(n >> 8n), Number(n & 0xffn)]);
  if (n < 0x100000000n) return new Uint8Array([m | 26, ...[24n, 16n, 8n, 0n].map((s) => Number((n >> s) & 0xffn))]);
  return new Uint8Array([m | 27, ...[56n, 48n, 40n, 32n, 24n, 16n, 8n, 0n].map((s) => Number((n >> s) & 0xffn))]);
}

export function cbor(value: CborValue): Uint8Array {
  if (value === null) return new Uint8Array([0xf6]);
  if (typeof value === "number" || typeof value === "bigint") return BigInt(value) >= 0n ? head(0, value) : head(1, -1n - BigInt(value));
  if (typeof value === "string") return cat(head(3, ascii(value).length), ascii(value));
  if (value instanceof Uint8Array) return cat(head(2, value.length), value);
  if (Array.isArray(value)) return cat(head(4, value.length), ...value.map(cbor));
  if (value instanceof Map) return cat(head(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)]));
  return cat(head(6, value.tag), cbor(value.value));
}

// ---------- AWS Nitro ----------

const nitroName = (cn: string): Uint8Array => name([["C", "US"], ["O", FIXTURE], ["OU", "AWS"], ["CN", cn]]);

/** A P-384 root and `intermediates` CAs under it, shaped like the Nitro chain. */
export function nitroAuthorities(validity: Validity, intermediates = 2, o: { lastIsCa?: boolean; lastMayNotSign?: boolean; rootPathLength?: number } = {}): Authority[] {
  const rootKeys = p384Key();
  const root: Authority = { key: rootKeys.privateKey, publicKey: rootKeys.publicKey, kind: "ecdsa-sha384", name: nitroName("synthetic.nitro-enclaves"), der: new Uint8Array() };
  root.der = certificate({ serial: 1, issuer: root, subject: root.name, publicKey: root.publicKey, ...validity, extensions: caExtensions(o.rootPathLength) });
  const chain = [root];
  for (let i = 0; i < intermediates; i++) {
    const keys = p384Key();
    const subject = nitroName(`synthetic-ca-${i + 1}.nitro-enclaves`);
    const last = i === intermediates - 1;
    const isCa = !(o.lastIsCa === false && last);
    // A CA by basicConstraints whose keyUsage does not allow signing certificates.
    const extensions = !isCa ? [keyUsageDigitalSignature()] : o.lastMayNotSign && last ? [basicConstraints(true, 0), keyUsageDigitalSignature()] : caExtensions(intermediates - 1 - i);
    const der = certificate({ serial: 100 + i, issuer: chain[i]!, subject, publicKey: keys.publicKey, ...validity, extensions });
    chain.push({ key: keys.privateKey, publicKey: keys.publicKey, kind: "ecdsa-sha384", name: subject, der });
  }
  return chain;
}

export function nitroLeaf(issuer: Issuer, validity: Validity, extra: Extension[] = [], outerAlgorithm?: Uint8Array) {
  const keys = p384Key();
  const der = certificate({ serial: 0x5eed, issuer, subject: nitroName("i-0synthetic-enc0synthetic.nitro-enclaves"), publicKey: keys.publicKey, ...validity, extensions: [basicConstraints(false), keyUsageDigitalSignature(), ...extra], outerAlgorithm });
  return { key: keys.privateKey, publicKey: keys.publicKey, der };
}

export type NitroFields = {
  moduleId?: string;
  digest?: string;
  timestampMs: number;
  pcrs?: Map<number, Uint8Array>;
  certificate: Uint8Array;
  cabundle: Uint8Array[];
  publicKey?: Uint8Array | null;
  userData?: Uint8Array | null;
  nonce?: Uint8Array | null;
};

export const nitroPcrs = (debug = false): Map<number, Uint8Array> => new Map(Array.from({ length: 16 }, (_, i) => [i, i < 3 ? filled(48, debug ? 0 : 0xc0 + i) : i === 4 ? filled(48, 0x44) : filled(48, 0)]));

export function nitroPayload(f: NitroFields): Map<CborValue, CborValue> {
  return new Map<CborValue, CborValue>([
    ["module_id", f.moduleId ?? "i-0synthetic-enc0synthetic"],
    ["digest", f.digest ?? "SHA384"],
    ["timestamp", f.timestampMs],
    ["pcrs", new Map<CborValue, CborValue>([...(f.pcrs ?? nitroPcrs())])],
    ["certificate", f.certificate],
    ["cabundle", f.cabundle],
    ["public_key", f.publicKey ?? null],
    ["user_data", f.userData ?? null],
    ["nonce", f.nonce ?? null],
  ]);
}

/** COSE_Sign1 (RFC 9052) over `payload`, ES384 unless `algorithm` says otherwise. */
export function coseSign1(payload: Uint8Array, key: KeyObject, o: { tagged?: boolean; algorithm?: number; protectedExtra?: [CborValue, CborValue][]; signedPayload?: Uint8Array } = {}): Uint8Array {
  const protectedHeader = cbor(new Map<CborValue, CborValue>([[1, o.algorithm ?? -35], ...(o.protectedExtra ?? [])]));
  const toSign = cbor(["Signature1", protectedHeader, new Uint8Array(), o.signedPayload ?? payload]);
  const signature = new Uint8Array(nodeSign("sha384", toSign, { key, dsaEncoding: "ieee-p1363" }));
  const message: CborValue = [protectedHeader, new Map(), payload, signature];
  return cbor(o.tagged ? { tag: 18, value: message } : message);
}

export const nitroDocument = (fields: NitroFields, key: KeyObject, o: Parameters<typeof coseSign1>[2] = {}): Uint8Array => coseSign1(cbor(nitroPayload(fields)), key, o);

// ---------- bindings ----------

export const CHANNEL_V1_DOMAIN = "tee-attest/channel/v1";
/** `channel/v1` report data: SHA-512(domain ‖ 0x00 ‖ tls_exporter ‖ nonce). */
export const channelV1 = (tlsExporter: Uint8Array, nonce: Uint8Array): Uint8Array => sha512(cat(ascii(CHANNEL_V1_DOMAIN), new Uint8Array([0]), tlsExporter, nonce));

/** A critical extension no verifier here processes (a private arc), for RFC 5280 §4.2 tests. */
export const unknownCriticalExtension = (): Extension => ({ oid: "1.3.6.1.4.1.99999.1", critical: true, value: octets(new Uint8Array([1])) });

// ---------- Intel TDX ----------

/** Where the fields of a TD report sit in a quote: a 48-byte header, then the 584-byte report. */
export const TD = { attributes: 48 + 120, mrTd: 48 + 136, mrConfigId: 48 + 184, rtmr0: 48 + 328, rtmr1: 48 + 376, rtmr2: 48 + 424, rtmr3: 48 + 472, reportData: 48 + 520, end: 48 + 584 } as const;

const p256Key = () => generateKeyPairSync("ec", { namedCurve: "P-256" });
/** The 64 bytes x‖y of a P-256 public key. */
const p256Point = (key: KeyObject) => new Uint8Array(key.export({ type: "spki", format: "der" })).slice(-64);
const p256Raw = (key: KeyObject, message: Uint8Array) => new Uint8Array(nodeSign("sha256", message, { key, dsaEncoding: "ieee-p1363" }));
const le = (value: number, bytes: number) => new Uint8Array(Array.from({ length: bytes }, (_, i) => (value >>> (8 * i)) & 0xff));
const SGX_EXTENSIONS = "1.2.840.113741.1.13.1";

/** The value of one extension of a certificate, found by its OID. */
function extensionValue(der: Uint8Array, dotted: string): Uint8Array {
  const wanted = oid(dotted);
  const at = Buffer.from(der).indexOf(Buffer.from(wanted));
  if (at < 0) throw new Error(`the certificate has no extension ${dotted}`);
  const octetString = at + wanted.length;
  if (der[octetString] !== 0x04) throw new Error(`extension ${dotted} is not followed by its value`);
  const first = der[octetString + 1]!;
  const [header, length] = first < 0x80 ? [2, first] : first === 0x81 ? [3, der[octetString + 2]!] : [4, (der[octetString + 2]! << 8) | der[octetString + 3]!];
  return der.slice(octetString + header, octetString + header + length);
}

/**
 * A PKI shaped like Intel's (P-256 throughout) and the means to put a TDX quote under it.
 *
 * A TDX quote cannot be made without Intel's keys. What can be made is a quote in the same
 * format under another root: a genuine quote's TD report with fields changed, signed by a new
 * attestation key that a new PCK key certifies, with Intel's TCB info and QE identity signed
 * again by a new TCB signing key. `genuine` supplies what is only copied: the quote (its
 * header, TD report and QE report) and its collateral (the PCK certificate's SGX extension,
 * which names the platform, and the TCB info and QE identity texts).
 *
 * The production pin rejects everything made here. A host that sets
 * `anchors.intel_root_ca_der` to `root` gets a verdict marked `trust_anchors: "custom"`.
 */
export function intelShapedAuthorities(validity: Validity, genuine: { quote: Uint8Array; collateral: { pck_certificate_chain: string; tcb_info: string; qe_identity: string } }) {
  type Party = { key: KeyObject; publicKey: KeyObject; name: Uint8Array };
  const party = (cn: string): Party => {
    const keys = p256Key();
    return { key: keys.privateKey, publicKey: keys.publicKey, name: name([["CN", cn], ["O", FIXTURE]]) };
  };
  const keyId = (key: KeyObject) => new Uint8Array(createHash("sha1").update(new Uint8Array(key.export({ type: "spki", format: "der" })).slice(-65)).digest());
  let serial = 0x20001;
  const cert = (issuer: Party, subject: Party, ca: number | undefined, extra: Extension[] = []) =>
    certificate({
      serial: serial++,
      issuer: { key: issuer.key, kind: "ecdsa-sha256", name: issuer.name },
      subject: subject.name,
      publicKey: subject.publicKey,
      ...validity,
      extensions: [
        basicConstraints(ca !== undefined, ca),
        // CA: keyCertSign and cRLSign. Leaf: digitalSignature and nonRepudiation.
        { oid: "2.5.29.15", critical: true, value: ca === undefined ? bits(new Uint8Array([0xc0]), 6) : bits(new Uint8Array([0x06]), 1) },
        { oid: "2.5.29.14", value: octets(keyId(subject.publicKey)) },
        { oid: "2.5.29.35", value: seq(tlv(0x80, keyId(issuer.publicKey))) },
        ...extra,
      ],
    });
  /** An empty revocation list (version 2, CRL number 1). */
  const crl = (issuer: Party) => {
    const algorithm = signatureAlgorithm("ecdsa-sha256");
    const tbs = seq(int(1), algorithm, issuer.name, time(validity.notBefore), time(validity.notAfter), explicit(0, seq(seq(oid("2.5.29.20"), octets(int(1))), seq(oid("2.5.29.35"), octets(seq(tlv(0x80, keyId(issuer.publicKey))))))));
    return seq(tbs, algorithm, bits(signWith(issuer.key, "ecdsa-sha256", tbs)));
  };

  const [root, platformCa, pck, tcbSigning] = [party("Synthetic SGX Root CA"), party("Synthetic SGX PCK Platform CA"), party("Synthetic SGX PCK Certificate"), party("Synthetic SGX TCB Signing")];
  const rootDer = cert(root, root, 1);
  const platformCaDer = cert(root, platformCa, 0);
  const tcbSigningDer = cert(root, tcbSigning, undefined);
  const genuineLeaf = new Uint8Array(new X509Certificate(genuine.collateral.pck_certificate_chain).raw);
  const pckDer = cert(platformCa, pck, undefined, [{ oid: SGX_EXTENSIONS, value: extensionValue(genuineLeaf, SGX_EXTENSIONS) }]);
  const pckChain = pem(pckDer) + pem(platformCaDer) + pem(rootDer);
  const signedByIntel = (text: string) => hex(p256Raw(tcbSigning.key, ascii(text)));

  return {
    /** For `host.anchors.intel_root_ca_der`. */
    root: hex(rootDer),
    /** The collateral object of the contract (binary fields as hex). */
    collateral: {
      pck_crl_issuer_chain: pem(platformCaDer) + pem(rootDer),
      root_ca_crl: hex(crl(root)),
      pck_crl: hex(crl(platformCa)),
      tcb_info_issuer_chain: pem(tcbSigningDer) + pem(rootDer),
      tcb_info: genuine.collateral.tcb_info,
      tcb_info_signature: signedByIntel(genuine.collateral.tcb_info),
      qe_identity_issuer_chain: pem(tcbSigningDer) + pem(rootDer),
      qe_identity: genuine.collateral.qe_identity,
      qe_identity_signature: signedByIntel(genuine.collateral.qe_identity),
      pck_certificate_chain: pckChain,
    },
    /** A quote whose header and TD report are the genuine ones with `patches` written in (offset in the quote → bytes). */
    quote(patches: [number, Uint8Array][] = []): Uint8Array {
      const signed = genuine.quote.slice(0, TD.end);
      for (const [at, bytes] of patches) signed.set(bytes, at);
      const attestation = p256Key();
      const attestationKey = p256Point(attestation.publicKey);
      const authData = filled(32, 0x03);
      // The QE report (384 bytes) follows the 4-byte length, the 64-byte signature, the
      // 64-byte key and the 6-byte certification data header. Its report data commits to the
      // attestation key.
      const qeAt = TD.end + 4 + 128 + 6;
      const qeReport = genuine.quote.slice(qeAt, qeAt + 384);
      qeReport.set(sha256(cat(attestationKey, authData)), 320);
      qeReport.fill(0, 352, 384);
      const chain = ascii(pckChain);
      const qeCertification = cat(qeReport, p256Raw(pck.key, qeReport), le(authData.length, 2), authData, le(5, 2), le(chain.length, 4), chain);
      const authentication = cat(p256Raw(attestation.privateKey, signed), attestationKey, le(6, 2), le(qeCertification.length, 4), qeCertification);
      return cat(signed, le(authentication.length, 4), authentication);
    },
  };
}

/** A dstack runtime event (RTMR3) and the log and register value a list of them gives. */
export type DstackEvent = [name: string, payload: Uint8Array];
const DSTACK_EVENT_TYPE = 0x08000001;
const sha384 = (bytes: Uint8Array): Uint8Array => new Uint8Array(createHash("sha384").update(bytes).digest());
export const dstackEventDigest = ([event, payload]: DstackEvent) => sha384(cat(le(DSTACK_EVENT_TYPE, 4), ascii(":"), ascii(event), ascii(":"), payload));
export const dstackRtmr3 = (events: DstackEvent[]) => events.reduce((register, event) => sha384(cat(register, dstackEventDigest(event))), filled(48, 0));
export const dstackEventLog = (events: DstackEvent[]) => events.map((event) => ({ imr: 3, event_type: DSTACK_EVENT_TYPE, event: event[0], event_payload: hex(event[1]), digest: hex(dstackEventDigest(event)) }));

/** A TPM2_Quote over the actual report and a one-event TCG2 SHA-256 log, signed by a throwaway AK. */
export function tpmBoot(report: Uint8Array, validity: Validity) {
  const ak = p256Key();
  const subject = name([["CN", "Synthetic TPM AK"]]);
  const cert = certificate({
    serial: 1, issuer: { name: subject, key: ak.privateKey, kind: "ecdsa-sha256" },
    subject, publicKey: ak.publicKey, ...validity, extensions: [basicConstraints(false), keyUsageDigitalSignature()],
  });
  const digest = sha256(ascii("synthetic UKI"));
  const pcr4 = sha256(cat(filled(32, 0), digest));
  const pcrs = { "4": hex(pcr4) };
  const spec = cat(ascii("Spec ID Event03\0"), le(0, 4), unhex("00020002"), le(1, 4), le(0xb, 2), le(32, 2), le(0, 1));
  const log = cat(
    le(0, 4), le(3, 4), filled(20, 0), le(spec.length, 4), spec, // EV_NO_ACTION
    le(4, 4), le(0x80000003, 4), le(1, 4), le(0xb, 2), digest, le(0, 4), // EV_EFI_BOOT_SERVICES_APPLICATION
  );
  const message = cat(
    unhex("ff544347801800000020"), sha256(report), // magic, quote, empty signer, qualifying data
    filled(25, 0), // clock info and firmware version
    unhex("00000001000b031000000020"), sha256(pcr4), // one SHA-256 bank, PCR 4, digest
  );
  const rs = p256Raw(ak.privateKey, message);
  const signature = cat(unhex("0018000b0020"), rs.slice(0, 32), unhex("0020"), rs.slice(32));
  const raw64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
  return {
    evidence: { message: raw64(message), signature: raw64(signature), ak_cert: raw64(cert), pcrs, event_log: raw64(log) },
    policy: { required: true, ak_spki_sha256: spkiSha256(ak.publicKey), require_event_log: true, expected_pcr4_boot_digest: hex(digest), pcrs },
  };
}
