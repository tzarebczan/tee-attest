// AMD SEV-SNP: the attestation report and its certificate chain (UNIVERSAL §4.2).
//
// A report is 1184 bytes signed with ECDSA P-384 by the chip's VCEK or the cloud's VLEK. That
// key's certificate is signed by AMD's intermediate (ASK), which is signed by AMD's root (ARK).
// The root is pinned by its key; everything else comes with the request and is verified.
import { DerError, Reader, TAG } from "./der.js";
import { compareBytes, equalBytes, hexEncode, pemCertificates } from "./encoding.js";
import { malformed, rejected, unavailable } from "./hardware.js";
import { VerifyError } from "./model.js";
import { amdRoots } from "./trust.js";
import { Cert, derSmallInteger, derText, verifyP384Raw } from "./x509.js";
export const REPORT_LEN = 0x4a0;
const SIGNED_LEN = 0x2a0;
export const KDS_URL = "https://kdsintf.amd.com";
const POLICY_SMT = 1n << 16n;
const POLICY_RESERVED_ONE = 1n << 17n;
export const POLICY_MIGRATE_MA = 1n << 18n;
export const POLICY_DEBUG = 1n << 19n;
export const POLICY_SINGLE_SOCKET = 1n << 20n;
const OID_PRODUCT_NAME = "1.3.6.1.4.1.3704.1.2";
const OID_BL_SPL = "1.3.6.1.4.1.3704.1.3.1";
const OID_TEE_SPL = "1.3.6.1.4.1.3704.1.3.2";
const OID_SNP_SPL = "1.3.6.1.4.1.3704.1.3.3";
const OID_UCODE_SPL = "1.3.6.1.4.1.3704.1.3.8";
const OID_FMC_SPL = "1.3.6.1.4.1.3704.1.3.9";
const OID_HWID = "1.3.6.1.4.1.3704.1.4";
const OID_CSP_ID = "1.3.6.1.4.1.3704.1.5";
const PRODUCTS = ["Milan", "Genoa", "Turin"];
class Report {
    bytes;
    view;
    constructor(bytes) {
        if (bytes.length !== REPORT_LEN)
            throw malformed(`an SEV-SNP report is ${REPORT_LEN} bytes, got ${bytes.length}`);
        this.bytes = bytes;
        this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        if (this.version < 2 || this.version > 5)
            throw malformed(`report version ${this.version} is not one this verifier knows (2 to 5)`);
    }
    u32(at) {
        return this.view.getUint32(at, true);
    }
    u64(at) {
        return this.view.getBigUint64(at, true);
    }
    get version() {
        return this.u32(0x000);
    }
    get guestSvn() {
        return this.u32(0x004);
    }
    get policy() {
        return this.u64(0x008);
    }
    get vmpl() {
        return this.u32(0x030);
    }
    get signatureAlgo() {
        return this.u32(0x034);
    }
    get flags() {
        return this.u32(0x048);
    }
    get reportData() {
        return this.bytes.subarray(0x050, 0x090);
    }
    get chipId() {
        return this.bytes.subarray(0x1a0, 0x1e0);
    }
    get reportedTcb() {
        return this.bytes.subarray(0x180, 0x188);
    }
    /** Family and model, which reports carry from version 3 on. */
    get cpuid() {
        return this.version >= 3 ? [this.bytes[0x188], this.bytes[0x189]] : undefined;
    }
    /** The key that signed the report, or the reason there is none as text. */
    signer() {
        const key = (this.flags >>> 2) & 0x7;
        if (key === 0)
            return "vcek";
        if (key === 1)
            return "vlek";
        return { error: key === 7 ? "the report is not signed (SIGNING_KEY is none)" : `unknown SIGNING_KEY ${key}` };
    }
    /** r‖s big-endian, from the report's two 72-byte little-endian fields. */
    signature() {
        const out = new Uint8Array(96);
        [SIGNED_LEN, SIGNED_LEN + 72].forEach((at, i) => {
            const le = this.bytes.subarray(at, at + 72);
            if (le.subarray(48).some((b) => b !== 0))
                throw rejected("a signature component is larger than the P-384 field");
            for (let j = 0; j < 48; j++)
                out[i * 48 + j] = le[47 - j];
        });
        return out;
    }
}
function productOfCpuid(family, model) {
    if (family === 0x19 && model <= 0x0f)
        return "Milan";
    if (family === 0x19 && ((model >= 0x10 && model <= 0x1f) || (model >= 0xa0 && model <= 0xaf)))
        return "Genoa";
    if (family === 0x1a && model <= 0x11)
        return "Turin";
    return undefined;
}
const cpuidProduct = (report) => {
    const cpuid = report.cpuid;
    return cpuid ? productOfCpuid(cpuid[0], cpuid[1]) : undefined;
};
/** Turin moved the TCB bytes and added the FMC level. */
function decodeTcb(bytes, product) {
    if (product === "Turin")
        return { bootloader: bytes[1], tee: bytes[2], snp: bytes[3], microcode: bytes[7], fmc: bytes[0] };
    return { bootloader: bytes[0], tee: bytes[1], snp: bytes[6], microcode: bytes[7] };
}
/** What a host must fetch from AMD's key server, which this engine never contacts. */
function kdsNeeds(report, signer, hint, wantLeaf, wantChain) {
    const known = cpuidProduct(report) ?? (hint !== undefined && PRODUCTS.includes(hint) ? hint : undefined);
    const needs = [];
    for (const product of known ? [known] : PRODUCTS) {
        if (wantLeaf && signer === "vcek") {
            const tcb = decodeTcb(report.reportedTcb, product);
            const turin = product === "Turin";
            const hwid = hexEncode(turin ? report.chipId.subarray(0, 8) : report.chipId);
            const fmc = turin ? `fmcSPL=${tcb.fmc ?? 0}&` : "";
            needs.push({
                kind: "amd-kds-vcek",
                product,
                url: `${KDS_URL}/vcek/v1/${product}/${hwid}?${fmc}blSPL=${tcb.bootloader}&teeSPL=${tcb.tee}&snpSPL=${tcb.snp}&ucodeSPL=${tcb.microcode}`,
            });
        }
        if (wantChain)
            needs.push({ kind: "amd-kds-chain", product, url: `${KDS_URL}/${signer}/v1/${product}/cert_chain` });
    }
    if (wantLeaf && signer === "vlek")
        needs.push({ kind: "amd-vlek", note: "a VLEK certificate comes from the cloud provider, with the evidence" });
    return needs;
}
function leafKind(cert) {
    if (cert.extension(OID_HWID))
        return "vcek";
    if (cert.extension(OID_CSP_ID))
        return "vlek";
    return undefined;
}
/** AMD 58369, table 9. Read only from the leaf that verified the report. */
function vlekCspId(leaf) {
    const reader = new Reader(leaf.extension(OID_CSP_ID) ?? new Uint8Array());
    try {
        const value = reader.value(reader.take(TAG.ia5String));
        reader.finish();
        if (value.length && value.every((byte) => byte <= 0x7f))
            return new TextDecoder().decode(value);
    }
    catch (error) {
        if (!(error instanceof DerError))
            throw error;
    }
    throw rejected("the VLEK certificate has no readable CSP ID");
}
// A repeated copy of one issuer cannot supply both the intermediate and the root.
function incompleteChain(rsa) {
    return rsa.every((cert) => equalBytes(cert.der, rsa[0].der));
}
async function buildChain(evidence, report, signer, host) {
    const hint = evidence.productHint;
    const certs = evidence.certs.map((der) => {
        const cert = Cert.tryParse(der);
        if (!cert)
            throw rejected("a certificate with the report does not parse");
        return cert;
    });
    const { pins, custom } = amdRoots(host);
    const pinOf = (cert) => {
        const spki = cert.spkiSha256Hex();
        return pins.find(([, pin]) => pin === spki)?.[0];
    };
    const leaves = certs
        .filter((c) => c.isP384() && leafKind(c) === signer)
        .sort((a, b) => compareBytes(a.der, b.der))
        .filter((c, i, all) => i === 0 || !equalBytes(c.der, all[i - 1].der));
    const rsa = certs.filter((c) => c.isRsa());
    const [leaf] = leaves;
    if (!leaf)
        throw unavailable(`the report's ${signer.toUpperCase()} certificate did not come with the request`, kdsNeeds(report, signer, hint, true, incompleteChain(rsa)));
    if (leaves.length > 1)
        throw rejected(`more than one ${signer.toUpperCase()} certificate came with the report`);
    if (incompleteChain(rsa))
        throw unavailable("AMD's certificate chain (intermediate and ARK) is incomplete", kdsNeeds(report, signer, hint, false, true));
    const ark = rsa.find((c) => pinOf(c) !== undefined);
    if (!ark)
        throw rejected("no certificate with the report is a pinned AMD root (ARK)");
    const pinnedProduct = pinOf(ark);
    const ask = rsa.find((c) => !equalBytes(c.der, ark.der) && leaf.issuedByName(c));
    if (!ask)
        throw rejected("no certificate with the report is the issuer of the leaf certificate (ASK)");
    for (const [what, cert] of [["the AMD root (ARK)", ark], ["the AMD intermediate (ASK)", ask], ["the leaf certificate", leaf]]) {
        const unknown = cert.unknownCriticalExtension();
        if (unknown)
            throw rejected(`${what} has a critical extension this verifier does not know (${unknown})`);
    }
    const step = (what, problem) => {
        if (problem !== undefined)
            throw rejected(`${what}: ${problem}`);
    };
    step("the AMD root (ARK)", ark.invalidAt(host.now));
    step("the AMD root's own signature", await ark.notSignedBy(ark));
    if (!ark.isSelfIssued() || ark.caPathLen() === null)
        throw rejected("the pinned AMD root is not a self-issued CA certificate");
    step("the AMD intermediate (ASK)", ask.invalidAt(host.now));
    if (!ask.issuedByName(ark) || ask.caPathLen() === null)
        throw rejected("the intermediate is not a CA certificate issued by the pinned AMD root");
    step("the intermediate's signature by the AMD root", await ask.notSignedBy(ark));
    step("the leaf certificate", leaf.invalidAt(host.now));
    step("the leaf certificate's signature by the intermediate", await leaf.notSignedBy(ask));
    // The pin table names the product for AMD's roots. A host's own root names itself.
    let product = pinnedProduct;
    if (product === "") {
        const cn = ark.subjectCn();
        product = cn?.startsWith("ARK-") ? cn.slice(4) : "unknown";
    }
    return { leaf, product, custom };
}
/** The leaf certificate must be for this report's TCB and, for a VCEK, for this chip. */
function checkLeafMatches(leaf, report, signer, tcb) {
    const spl = (oid, name) => {
        const value = leaf.extension(oid);
        const level = value ? derSmallInteger(value) : undefined;
        if (level === undefined)
            throw rejected(`the leaf certificate has no readable ${name}`);
        return level;
    };
    const pairs = [
        ["blSPL", spl(OID_BL_SPL, "blSPL"), tcb.bootloader],
        ["teeSPL", spl(OID_TEE_SPL, "teeSPL"), tcb.tee],
        ["snpSPL", spl(OID_SNP_SPL, "snpSPL"), tcb.snp],
        ["ucodeSPL", spl(OID_UCODE_SPL, "ucodeSPL"), tcb.microcode],
    ];
    if (tcb.fmc !== undefined)
        pairs.push(["fmcSPL", spl(OID_FMC_SPL, "fmcSPL"), tcb.fmc]);
    const differing = pairs.find(([, inCert, inReport]) => inCert !== inReport);
    if (differing)
        throw rejected(`the leaf certificate is for ${differing[0]} ${differing[1]}, the report says ${differing[2]}`);
    if (signer === "vcek") {
        const hwid = leaf.extension(OID_HWID);
        if (!hwid)
            throw rejected("the VCEK certificate has no hardware id");
        const chip = report.chipId;
        // MASK_CHIP_KEY and MASK_CHIP_ID leave the chip id zero: the signature alone ties the report to the key.
        const masked = chip.every((b) => b === 0);
        const same = hwid.length === 64 ? equalBytes(hwid, chip) : hwid.length === 8 ? equalBytes(hwid, chip.subarray(0, 8)) && chip.subarray(8).every((b) => b === 0) : false;
        if (!masked && !same)
            throw rejected("the VCEK certificate is for another chip than the report's");
    }
}
const hex64 = (value) => `0x${value.toString(16).padStart(16, "0")}`;
/** The report's fields as facts. With a product, the four TCB values are decoded for it. */
function summary(report, product) {
    const bytes = report.bytes;
    const policy = report.policy;
    const facts = {
        version: report.version,
        guest_svn: report.guestSvn,
        policy: hex64(policy),
        policy_flags: {
            abi_major: Number((policy >> 8n) & 0xffn),
            abi_minor: Number(policy & 0xffn),
            smt: (policy & POLICY_SMT) !== 0n,
            migrate_ma: (policy & POLICY_MIGRATE_MA) !== 0n,
            debug: (policy & POLICY_DEBUG) !== 0n,
            single_socket: (policy & POLICY_SINGLE_SOCKET) !== 0n,
        },
        vmpl: report.vmpl,
        platform_info: hex64(report.u64(0x040)),
    };
    for (const [name, from, to] of [
        ["family_id", 0x010, 0x020],
        ["image_id", 0x020, 0x030],
        ["report_data", 0x050, 0x090],
        ["measurement", 0x090, 0x0c0],
        ["host_data", 0x0c0, 0x0e0],
        ["id_key_digest", 0x0e0, 0x110],
        ["author_key_digest", 0x110, 0x140],
        ["report_id", 0x140, 0x160],
        ["report_id_ma", 0x160, 0x180],
        ["chip_id", 0x1a0, 0x1e0],
    ]) {
        facts[name] = hexEncode(bytes.subarray(from, to));
    }
    if (product !== undefined) {
        facts.product = product;
        for (const [name, at] of [["current_tcb", 0x038], ["reported_tcb", 0x180], ["committed_tcb", 0x1e0], ["launch_tcb", 0x1f0]]) {
            facts[name] = decodeTcb(bytes.subarray(at, at + 8), product);
        }
    }
    const cpuid = report.cpuid;
    if (cpuid)
        facts.cpuid = { family: cpuid[0], model: cpuid[1], stepping: bytes[0x18a] };
    return facts;
}
function parseReport(body) {
    return new Report(body);
}
export function inspect(evidence) {
    const report = parseReport(evidence.body);
    const out = summary(report, cpuidProduct(report) ?? evidence.productHint);
    const signer = report.signer();
    if (typeof signer !== "string") {
        out.signer = signer.error;
        return { summary: out, needs: [] };
    }
    out.signer = signer;
    const certs = evidence.certs.flatMap((der) => Cert.tryParse(der) ?? []);
    const hasLeaf = certs.some((c) => c.isP384() && leafKind(c) === signer);
    const rsa = certs.filter((c) => c.isRsa());
    return { summary: out, needs: kdsNeeds(report, signer, evidence.productHint, !hasLeaf, incompleteChain(rsa)) };
}
export async function verify(evidence, host) {
    const report = parseReport(evidence.body);
    if (report.signatureAlgo !== 1)
        throw rejected(`signature algorithm ${report.signatureAlgo} is not ECDSA P-384 with SHA-384`);
    if ((report.policy & POLICY_RESERVED_ONE) === 0n)
        throw rejected("the guest policy's reserved bit 17 is not set");
    const signer = report.signer();
    if (typeof signer !== "string")
        throw rejected(signer.error);
    const chain = await buildChain(evidence, report, signer, host);
    const key = chain.leaf.publicKey();
    if (key.kind !== "p384")
        throw rejected("the leaf certificate's key is not on P-384");
    const signature = report.signature();
    if (!verifyP384Raw(key.point, evidence.body.subarray(0, SIGNED_LEN), signature)) {
        throw rejected(`the report's signature by its ${signer.toUpperCase()} key: the ECDSA signature does not verify`);
    }
    // MSG_REPORT_REQ takes a VMPL of 0 to 3. Any other value is not a report the guest asked
    // for, so its report data is not the guest's.
    if (report.vmpl > 3)
        throw rejected(`the report's VMPL is 0x${report.vmpl.toString(16)}: it was not requested by the guest`);
    const cpuid = report.cpuid;
    if (cpuid) {
        const byCpuid = productOfCpuid(cpuid[0], cpuid[1]);
        const hex2 = (n) => `0x${n.toString(16).padStart(2, "0")}`;
        if (byCpuid === undefined) {
            throw rejected(`the report names a processor this verifier does not know (family ${hex2(cpuid[0])}, model ${hex2(cpuid[1])}), so it cannot be matched to its certificates`);
        }
        if (byCpuid !== chain.product)
            throw rejected(`the report is from a ${byCpuid} processor, its certificates are ${chain.product}'s`);
    }
    const reportedTcb = decodeTcb(report.reportedTcb, chain.product);
    checkLeafMatches(chain.leaf, report, signer, reportedTcb);
    const facts = summary(report, chain.product);
    facts.signer = signer;
    if (signer === "vlek")
        facts.csp_id = vlekCspId(chain.leaf);
    const productName = chain.leaf.extension(OID_PRODUCT_NAME);
    const name = productName ? derText(productName) : undefined;
    if (name !== undefined)
        facts.product_name = name;
    const measurements = {};
    for (const field of ["author_key_digest", "family_id", "host_data", "id_key_digest", "image_id", "measurement"])
        measurements[field] = facts[field];
    return {
        reportData: report.reportData.slice(),
        debug: (report.policy & POLICY_DEBUG) !== 0n,
        details: { kind: "snp", reportedTcb, policy: report.policy, vmpl: report.vmpl, guestSvn: report.guestSvn, product: chain.product, signer },
        measurements,
        facts,
        customAnchors: chain.custom,
    };
}
/**
 * The certificates of an SEV-SNP certificate table (the extended report's second blob): 24-byte
 * entries of GUID, offset and length, ended by a zero GUID. Throws VerifyError when it cannot be read.
 */
export function certTable(table) {
    const certs = [];
    const view = new DataView(table.buffer, table.byteOffset, table.byteLength);
    const strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
    const begin = [..."-----BEGIN"].map((c) => c.charCodeAt(0));
    for (let at = 0; at + 24 <= table.length; at += 24) {
        if (table.subarray(at, at + 16).every((b) => b === 0))
            return certs;
        const offset = view.getUint32(at + 16, true);
        const length = view.getUint32(at + 20, true);
        if (offset + length > table.length)
            throw VerifyError.malformed("snp.cert_table: a certificate table entry points outside the table");
        const data = table.subarray(offset, offset + length);
        if (begin.every((b, i) => data[i] === b)) {
            let text;
            try {
                text = strict.decode(data);
            }
            catch {
                throw VerifyError.malformed("snp.cert_table: a certificate table entry is not text");
            }
            try {
                certs.push(...pemCertificates("cert_table", text));
            }
            catch (error) {
                if (!(error instanceof VerifyError))
                    throw error;
                throw VerifyError.malformed(`snp.cert_table: ${error.message}`);
            }
        }
        else
            certs.push(data.slice());
        if (certs.length > 16)
            throw VerifyError.malformed("snp.cert_table: more than 16 certificates in the table");
    }
    throw VerifyError.malformed("snp.cert_table: the certificate table has no end entry");
}
//# sourceMappingURL=snp.js.map