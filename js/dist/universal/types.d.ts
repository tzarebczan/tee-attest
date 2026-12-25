/** Binary values: hex (an optional 0x), or `base64:` and standard base64. Certificates may be PEM. */
export type Binary = string;
export type Hex = string;
export type CheckName = "quote" | "tcb" | "no-debug" | "guest-policy" | "nonce" | "report-data" | "channel-binding" | "signer-binding" | "key-binding" | "tls-observed" | "workload" | "freshness" | "rtmr3" | "compose" | "gpu" | "measurements" | "tpm";
export interface Check {
    name: CheckName;
    ok: boolean;
    /** True when the check failed and the policy lists it as optional: reported, not rejecting. */
    optional: boolean;
    detail: string;
}
export interface Expect {
    /** The caller's fresh nonce, 16 to 512 bytes. */
    nonce?: Hex;
    /** TDX and SEV-SNP: the exact report data, zero padded on the right to 64 bytes. */
    report_data?: Hex;
    /** Nitro: the exact user_data. */
    user_data?: Hex;
    public_key?: Hex;
    /** The RFC 9266 exporter of the caller's own TLS connection, 32 bytes. */
    tls_exporter?: Hex;
    /** dstack gateways: SHA-256 of the TLS SubjectPublicKeyInfo the caller observed. */
    tls_spki_sha256?: Hex;
    /** The workload that must run: 64 lowercase hex characters. Read by the workload/v1 binding. */
    workload_digest?: string;
}
/** A workload as content-addressed layers. Every digest is 64 lowercase hex characters. */
export interface WorkloadManifest {
    schema: "workload/v1";
    baseDigest: string;
    /** Lowest first. The order is part of the digest. */
    layers: {
        name: string;
        sha256: string;
        bytes?: number;
    }[];
    profileDigest?: string;
}
export interface SnpTcb {
    bootloader?: number;
    tee?: number;
    snp?: number;
    microcode?: number;
    fmc?: number;
}
export interface Tpm2Evidence {
    /** Base64 `TPMS_ATTEST` bytes returned by `TPM2_Quote`. */
    message: string;
    /** Base64 `TPMT_SIGNATURE` bytes returned by `TPM2_Quote`. */
    signature: string;
    /** Base64 DER AK certificate (or PEM). */
    ak_cert: string;
    /** Optional base64 DER or PEM intermediate CA certificates. */
    cert_chain?: string[];
    /** Quoted SHA-256 PCR values: `{ "0": "<64-hex>", "4": "<64-hex>", ... }`. */
    pcrs: Record<string, Hex>;
    /** Optional base64 TCG2 crypto-agile event log (`binary_bios_measurements`). */
    event_log?: string;
}
/** A trust selector alone (root_ca_pem or ak_spki_sha256) does not require TPM evidence. */
export interface TpmPolicy {
    /** Require a valid TPM 2.0 quote bound to `SHA-256(hardware_report_bytes)`. */
    required?: boolean;
    /** Expected SHA-256 PCR values (`{ "4": "<64-hex>" }`). A nonempty map implies `required`. */
    pcrs?: Record<string, Hex>;
    /** Expected PCR 4 boot event digest. Also pin pcrs["4"] to require that PCR to be quoted. */
    expected_pcr4_boot_digest?: Hex;
    /** Require the TCG2 event log to be present and replay cleanly against every quoted PCR. */
    require_event_log?: boolean;
    /** Custom bare-metal/private TPM EK/AK root CA (PEM). Defaults to embedded GCP EK/AK Root CA. */
    root_ca_pem?: string;
    /** Direct pin of the AK SubjectPublicKeyInfo SHA-256 (64 lowercase hex), for bare-metal TPMs. */
    ak_spki_sha256?: Hex;
}
export interface Policy {
    /** Intel TCB statuses accepted. Default ["UpToDate"]. */
    allowed_tcb_statuses?: string[];
    /** Only tcb, rtmr3, compose and gpu may be optional. */
    optional_checks?: ("tcb" | "rtmr3" | "compose" | "gpu")[];
    /** Absent: the measurements check fails. "any" accepts any software on genuine hardware. */
    measurements?: "any" | {
        allow: Record<string, Hex>[];
    };
    require_gpu?: boolean;
    /** Nitro: the document may be at most this old. */
    max_age_seconds?: number;
    snp?: {
        min_tcb?: SnpTcb;
        allow_migration_agent?: boolean;
        require_single_socket?: boolean;
        min_guest_svn?: number;
        max_vmpl?: number;
        allowed_products?: ("Milan" | "Genoa" | "Turin")[];
        allowed_signers?: ("vcek" | "vlek")[];
    };
    tdx?: {
        /** The lowest Intel TCB evaluation the collateral may be from. A quote judged with older collateral fails `tcb`. */
        min_tcb_evaluation_data_number?: number;
        /** Allow an explicitly pinned all-zero `rtmr2` for Unified Kernel Image (UKI) guests under `workload/v1`. */
        allow_zero_rtmr2_uki?: boolean;
    };
    /** Optional TPM 2.0 measured-boot policy (GCP N2D SEV-SNP vTPM and bare-metal TPM 2.0 / COCONUT-SVSM). */
    tpm?: TpmPolicy;
    /** The layers the workload must be made of. Its digest is what the evidence must be bound to. */
    workload_manifest?: WorkloadManifest;
}
/** A part that names an expected value may fix its length with `bytes` (1 to 1024). Only one nonce or public_key part of a rule may leave it out. */
export type BindingRule = {
    hash: "sha256" | "sha384" | "sha512" | "none";
    parts: ({
        utf8: string;
    } | {
        hex: Hex;
    } | {
        expect: "nonce" | "tls_exporter" | "public_key" | "workload_digest";
        bytes?: number;
    })[];
};
export type Binding = "raw" | "fields" | "channel/v1" | "workload/v1" | BindingRule;
export interface Collateral {
    /** Intel's collateral for a TDX quote, as dcap-qvl reads it. */
    tdx?: Record<string, unknown>;
    /** AMD certificates for an SEV-SNP report: PEM or binary, any order. */
    snp_certs?: Binary[];
}
/** The canonical evidence shape of gcp-cvm, tank, sandbox, browser-tee and custom. Exactly one of tdx, snp, nitro. */
export interface CanonicalEvidence {
    tdx?: {
        quote: Binary;
    };
    snp?: {
        report: Binary;
        certs?: Binary | Binary[];
        cert_table?: Binary;
        product?: "Milan" | "Genoa" | "Turin";
    };
    nitro?: {
        document: Binary;
    };
    event_log?: unknown;
    app_compose?: string;
    /** The workload digest the guest says it runs, for the workload/v1 binding. */
    workload_digest?: string;
    /** Optional TPM 2.0 quote + TCG2 event log bound to SHA-256(hardware_report_bytes). */
    tpm?: Tpm2Evidence;
}
export interface Request {
    provider: string;
    evidence: CanonicalEvidence | Record<string, unknown>;
    expect?: Expect;
    policy?: Policy;
    binding?: Binding;
    collateral?: Collateral;
}
export interface ProviderDescriptor {
    id: string;
    title?: string;
    hardware: ("tdx" | "sev-snp" | "nitro")[];
    binding: Binding;
    dstack?: boolean;
    gaps?: string[];
}
/** What the embedding application decides. Never taken from a request. */
export interface Host {
    /** Unix seconds. Defaults to this machine's clock. */
    now?: number;
    /** Roots in place of the production pins. A verdict under them says trust_anchors "custom". */
    anchors?: {
        amd_ark_spki_sha256?: Hex[];
        nitro_root_der_sha256?: Hex[];
        intel_root_ca_der?: Hex;
    };
    providers?: ProviderDescriptor[];
}
export type ErrorCode = "evidence_malformed" | "unsupported_request" | "verifier_unavailable";
/** Collateral a host must fetch before the evidence can be judged. The URLs are fixed vendor addresses. */
export type Need = {
    kind: "intel-pcs-tdx";
    fmspc: string | null;
    ca: string | null;
    urls: {
        pck_crl: string;
        tcb_info: string;
        qe_identity: string;
        root_ca_crl: string;
    } | null;
} | {
    kind: "amd-kds-vcek" | "amd-kds-chain";
    product: string;
    url: string;
} | {
    kind: "amd-vlek";
    note: string;
};
export interface ErrorInfo {
    code: ErrorCode;
    message: string;
    /** For verifier_unavailable: what to fetch and pass as `collateral` before asking again. */
    needs?: Need[];
}
export interface Verdict {
    /** True only when every check that is not optional passed. */
    ok: boolean;
    result: "ok" | "attestation_rejected" | "measurements_changed" | "workload_digest_missing" | "workload_digest_mismatch" | ErrorCode;
    provider: string;
    hardware?: "tdx" | "sev-snp" | "nitro";
    binding?: string;
    trust_anchors: "production" | "custom";
    checks: Check[];
    facts: Record<string, unknown>;
    measurements: Record<string, string>;
    /** The workload digest the evidence is bound to and the caller pinned. Only when ok. */
    workload_digest?: string;
    error?: ErrorInfo;
    engine: {
        name: string;
        version: string;
    };
}
export interface Inspection {
    provider: string;
    hardware: "tdx" | "sev-snp" | "nitro";
    binding: string;
    /** Always false: inspect verifies nothing. */
    verified: false;
    summary: Record<string, unknown>;
    needs: Need[];
}
export interface ProviderInfo {
    id: string;
    title: string;
    status: "supported" | "preview";
    hardware: string[];
    evidence: string;
    bindings: string[];
    gaps: string[];
    builtin: boolean;
}
export interface VersionInfo {
    engine: {
        name: string;
        version: string;
    };
    hardware: string[];
    roots: Record<string, unknown>;
}
