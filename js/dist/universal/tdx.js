// Intel TDX: the DCAP quote, verified by @phala/dcap-qvl against Intel's SGX root (UNIVERSAL §4.1).
//
// The collateral (TCB info, QE identity, revocation lists and their issuer chains) comes with
// the request. Every piece of it is signed by Intel and checked up to the root, so who fetched
// it is not trusted. This file never fetches: a quote without collateral is `unavailable`, with
// the addresses a host should fetch.
import dcap from "@phala/dcap-qvl";
import { hexDecode, hexEncode } from "./encoding.js";
import { malformed, rejected, unavailable } from "./hardware.js";
import { JsonError, Num, parseJson } from "./json.js";
import { Unreadable, maybe, required, string, struct } from "./model.js";
import { intelRoot } from "./trust.js";
export const INTEL_PCS_URL = "https://api.trustedservices.intel.com";
export const INTEL_ROOT_CRL_URL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
const SGX_PPID = "1.2.840.113741.1.13.1.1";
const SGX_PCEID = "1.2.840.113741.1.13.1.3";
const SGX_TYPE = "1.2.840.113741.1.13.1.5";
/** The parts of the library this file uses that its type declarations leave loose. */
const library = dcap;
function parseQuote(body) {
    try {
        return dcap.Quote.parse(body);
    }
    catch (error) {
        throw malformed(`the TDX quote does not parse: ${message(error)}`);
    }
}
const message = (error) => (error instanceof Error ? error.message : String(error));
const hexBytes = (value) => {
    const bytes = typeof value === "string" ? hexDecode(value) : undefined;
    if (!bytes)
        throw new Unreadable("expected hex");
    return bytes;
};
const quoteCollateral = struct({
    pck_crl_issuer_chain: required(string),
    root_ca_crl: required(hexBytes),
    pck_crl: required(hexBytes),
    tcb_info_issuer_chain: required(string),
    tcb_info: required(string),
    tcb_info_signature: required(hexBytes),
    qe_identity_issuer_chain: required(string),
    qe_identity: required(string),
    qe_identity_signature: required(hexBytes),
    pck_certificate_chain: maybe(string),
}, { denyUnknown: false, denyRepeated: false });
/**
 * Tools disagree on how collateral bytes travel: hex strings (this engine, dcap-qvl's own
 * JSON) or arrays of numbers (dcap-qvl's JavaScript object). Both are accepted; the bytes are
 * signed by Intel either way.
 */
function hexByteFields(collateral) {
    if (!(collateral instanceof Map))
        return collateral;
    const out = new Map(collateral);
    for (const name of ["root_ca_crl", "pck_crl", "tcb_info_signature", "qe_identity_signature"]) {
        const items = out.get(name);
        if (!Array.isArray(items))
            continue;
        if (items.every((item) => item instanceof Num && item.int !== null && item.int >= 0n && item.int <= 255n)) {
            out.set(name, hexEncode(Uint8Array.from(items, (item) => Number(item.int))));
        }
    }
    return out;
}
/**
 * How recent the collateral is, in Intel's own words. Read only after the collateral verified:
 * the TCB info and the QE identity are then Intel's signed text. The lower of the two numbers
 * is the one that says how old the judgement can be.
 */
function collateralAge(collateral) {
    const member = (text, name) => {
        try {
            const value = parseJson(text);
            return value instanceof Map ? value.get(name) : undefined;
        }
        catch (error) {
            if (!(error instanceof JsonError))
                throw error;
            return undefined;
        }
    };
    const number = (text) => {
        const value = member(text, "tcbEvaluationDataNumber");
        return value instanceof Num && value.int !== null && value.int >= 0n && value.int <= 0xffffffffn ? Number(value.int) : undefined;
    };
    const text = (name) => {
        const value = member(collateral.tcb_info, name);
        return typeof value === "string" ? value : undefined;
    };
    const tcb = number(collateral.tcb_info);
    const qe = number(collateral.qe_identity);
    return { evaluation: tcb !== undefined && qe !== undefined ? Math.min(tcb, qe) : undefined, issueDate: text("issueDate"), nextUpdate: text("nextUpdate") };
}
const pckLeaf = (quote) => {
    const [leaf] = library.intel.extractCertChain(quote);
    if (!leaf)
        throw new Error("empty PCK certificate chain");
    return leaf;
};
/** What a host must fetch from Intel's Provisioning Certification Service for this quote. */
function collateralNeed(quote) {
    let fmspc = null;
    let ca = null;
    try {
        // The Rust engine names the FMSPC only when the whole Intel extension of the PCK certificate reads.
        const extension = library.utils.getIntelExtension(pckLeaf(quote));
        library.utils.findExtension([SGX_PPID], extension);
        library.utils.getCpuSvn(extension);
        library.utils.getPceSvn(extension);
        library.utils.findExtension([SGX_PCEID], extension);
        library.utils.findExtension([SGX_TYPE], extension);
        fmspc = hexEncode(Uint8Array.from(library.utils.getFmspc(extension)));
    }
    catch {
        fmspc = null;
    }
    try {
        const issuer = library.utils.getCertIssuer(pckLeaf(quote));
        ca = !issuer.includes("Processor") && issuer.includes("Platform") ? "platform" : "processor";
    }
    catch {
        ca = null;
    }
    const urls = fmspc !== null && ca !== null
        ? {
            pck_crl: `${INTEL_PCS_URL}/sgx/certification/v4/pckcrl?ca=${ca}&encoding=der`,
            tcb_info: `${INTEL_PCS_URL}/tdx/certification/v4/tcb?fmspc=${fmspc}`,
            qe_identity: `${INTEL_PCS_URL}/tdx/certification/v4/qe/identity?update=standard`,
            root_ca_crl: INTEL_ROOT_CRL_URL,
        }
        : null;
    return { kind: "intel-pcs-tdx", fmspc, ca, urls };
}
export function inspect(evidence) {
    const quote = parseQuote(evidence.body);
    const summary = { quote_version: quote.header.version, tee_type: quote.header.teeType };
    const td = quote.report.asTd10();
    if (td) {
        summary.report_data = hexEncode(td.reportData);
        summary.mr_td = hexEncode(td.mrTd);
    }
    return { summary, needs: evidence.collateral === undefined ? [collateralNeed(quote)] : [] };
}
export function verify(evidence, host) {
    const quote = parseQuote(evidence.body);
    if (evidence.collateral === undefined)
        throw unavailable("Intel collateral for this platform did not come with the request", [collateralNeed(quote)]);
    let collateral;
    try {
        collateral = quoteCollateral(hexByteFields(evidence.collateral));
    }
    catch (error) {
        if (!(error instanceof Unreadable))
            throw error;
        throw malformed(`the collateral is not a DCAP collateral object: ${error.message}`);
    }
    const root = intelRoot(host);
    let verifier;
    if (root === undefined)
        verifier = library.QuoteVerifier.newProd();
    else {
        const der = hexDecode(root);
        if (!der)
            throw malformed("the host's Intel root is not hex");
        verifier = library.QuoteVerifier.newWithRootCa(der);
    }
    // The Rust verifier reads an empty PCK chain as no certificates; the JavaScript one would fall back to the quote's own chain.
    if (collateral.pck_certificate_chain === "")
        throw rejected("Certificate chain is too short in quote");
    let td;
    let status;
    let advisoryIds;
    try {
        const verified = verifier.verify(evidence.body, collateral, Number(host.now));
        td = verified.report.asTd10();
        status = verified.status;
        advisoryIds = [...verified.advisory_ids];
    }
    catch (error) {
        throw rejected(message(error));
    }
    if (!td)
        throw rejected("an SGX enclave report, not a TDX TD report");
    if (typeof status !== "string" || !advisoryIds.every((id) => typeof id === "string"))
        throw rejected("the verifier returned no TCB status");
    const age = collateralAge(collateral);
    const facts = {
        quote_version: quote.header.version,
        tcb_status: status,
        advisory_ids: advisoryIds,
        tcb_evaluation_data_number: age.evaluation ?? null,
        tcb_info_issue_date: age.issueDate ?? null,
        tcb_info_next_update: age.nextUpdate ?? null,
    };
    const fields = [
        ["td_attributes", td.tdAttributes],
        ["xfam", td.xfam],
        ["mr_seam", td.mrSeam],
        ["mr_td", td.mrTd],
        ["mr_config_id", td.mrConfigId],
        ["mr_owner", td.mrOwner],
        ["mr_owner_config", td.mrOwnerConfig],
        ["rtmr0", td.rtMr0],
        ["rtmr1", td.rtMr1],
        ["rtmr2", td.rtMr2],
        ["rtmr3", td.rtMr3],
        ["report_data", td.reportData],
    ];
    for (const [name, value] of fields)
        facts[name] = hexEncode(value);
    const measurements = {};
    for (const name of ["mr_config_id", "mr_owner", "mr_owner_config", "mr_seam", "mr_td", "rtmr0", "rtmr1", "rtmr2", "rtmr3"])
        measurements[name] = facts[name];
    return {
        reportData: Uint8Array.from(td.reportData),
        // TDATTRIBUTES bit 0 is TUD.DEBUG.
        debug: (td.tdAttributes[0] & 1) === 1,
        details: { kind: "tdx", tcbStatus: status, advisoryIds, tcbEvaluationDataNumber: age.evaluation, mrConfigId: Uint8Array.from(td.mrConfigId), rtmr3: Uint8Array.from(td.rtMr3) },
        measurements,
        facts,
        customAnchors: root !== undefined,
    };
}
//# sourceMappingURL=tdx.js.map