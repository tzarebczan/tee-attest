# tee-attest universal: one verifier for any TEE, any provider, any runtime

Version 1 (preview). [SPEC.md](SPEC.md) is the contract of the confidential-inference client
(attest a model provider, pin it, seal prompts, check reply signatures). This document is the
contract of the layer under and beside it: **is this hardware evidence genuine, and is it bound
to what I expect?** for Intel TDX, AMD SEV-SNP and AWS Nitro, from any provider, in any
runtime. SPEC.md is unchanged by it.

The rules that do not bend:

- **Fail closed.** A check that cannot be made fails. Nothing is skipped silently.
- **No self-reported trust.** A provider's `"verified": true` is never read. Only signatures
  that chain to a pinned vendor root count.
- **The engine is a pure function.** It has no network, no clock, no randomness and no files.
  Bytes, collateral, policy and the host's time go in; a verdict comes out. The same input
  gives the same verdict in a browser, a Cloudflare Worker, Node, Deno, Bun or a native
  binary.
- **Production cryptography is widely deployed Rust, never experimental code.** The engine is
  `rust/core` (`tee-attest-core`), built from the RustCrypto crates (`p256`, `p384`, `ecdsa`,
  `rsa`, `sha2`, `sha3`, `hkdf`, `x509-cert`, `der`) and Phala's `dcap-qvl` with its RustCrypto
  backend. It contains no hand-written primitive and `#![forbid(unsafe_code)]`. The
  WebAssembly package is a build of that same crate. §13 says exactly which of these crates
  have and have not been independently audited, and why the experimental Blood language is
  not used for any verifier.

## 1. The four layers

```
Layer 4  Surfaces      Rust crate · WebAssembly (browser, edge, server) with a worker pool ·
                       JavaScript · HTTP router with a collateral cache and signed receipts ·
                       MCP server for agents                                         (§10)
Layer 3  Providers     near · venice · phala-dstack · gcp-cvm · aws-nitro · tank · sandbox ·
                       browser-tee · custom · providers a host registers  one file each (§9)
Layer 2  Bindings      report-data rules · TLS exporter channel binding · nonce · key ·
                       policy (debug, TCB, guest policy, measurements) · dstack RTMR3
                       replay and compose hash · workload digest                    (§5–§8)
Layer 1  Hardware      Intel TDX (DCAP v4/v5) · AMD SEV-SNP (VCEK/VLEK → ASK → ARK) ·
                       AWS Nitro (COSE_Sign1 → Nitro root)        one trait, one file each (§4)
```

A layer only uses the layers below it. A provider adapter cannot verify hardware itself and
cannot add a check: it turns the provider's evidence into a *bundle* (hardware evidence, a
binding rule, optionally a dstack workload) and the engine judges every bundle the same way.
That is what keeps a new provider from weakening anything.

| Layer | Code | Built |
|---|---|---|
| 1 | `rust/core/src/hardware/{tdx,snp,nitro}.rs` | TDX, SEV-SNP, Nitro. NVIDIA GPU and ARM CCA: §4.6, §4.7 |
| 2 | `rust/core/src/bindings/`, `engine.rs`, `model.rs` | all of §5–§8 except OCI/EROFS image digests (§8.2) |
| 3 | `rust/core/src/providers/*.rs` | nine adapters and host registration |
| 4 | `rust/`, `wasm/`, `js/src/universal/`, `router/`, `mcp/` | Rust, WASM, JS, router, MCP. Python and Go: §10.8 |

## 2. The call

One operation, `verify`, takes a **request** (from whoever asks) and a **host** (from the
application that embeds the engine). They are separate on purpose: nothing in a request can
set the time, the TEE vendor roots or the provider registry. TPM trust selectors (§8.4) are
separate caller policy; never take them from the guest.

### 2.1 Request

```jsonc
{
  "provider": "aws-nitro",                  // a registry id (§9)
  "evidence": { "document": "base64:hEShATgi…" },   // the shape that provider's adapter reads
  "expect": {                               // what the caller expects the evidence to be bound to
    "nonce": "…hex…",                       // 16 to 512 bytes, the caller's own fresh value
    "report_data": "…hex…",                 // TDX, SEV-SNP: the exact report data (1 to 64 bytes)
    "user_data": "…hex…",                   // Nitro: the exact user_data (1 to 512 bytes)
    "public_key": "…hex…",                  // the key the caller will encrypt to or talk to
    "tls_exporter": "…hex…",                // 32 bytes, from the caller's own TLS connection (§6)
    "tls_spki_sha256": "…hex…",             // dstack gateways: the TLS key the caller observed
    "workload_digest": "…64 lowercase hex…" // the workload that must run (§8.3)
  },
  "policy": { … },                          // §7
  "binding": "channel/v1",                  // the report-data rule, where the adapter offers a choice (§5)
  "collateral": { "tdx": { … }, "snp_certs": ["-----BEGIN CERTIFICATE-----…"] }   // §4.4
}
```

This lists every field, not one request that would pass. Which `expect` fields a request may
carry depends on its binding (§5), and one the binding does not read is `unsupported_request`:
`channel/v1` reads `tls_exporter` and `nonce`, and `workload_digest` needs
`workload/v1` or a rule that names it (§8.3).

Every object is closed: an unknown field anywhere in the request is `unsupported_request`.
A misspelt policy field must not silently become no policy, and `"verified": true` has nowhere
to go.

A request or policy field may be left out; it may not be `null`. Provider evidence is parsed separately (§3.1). Many JSON writers turn an `undefined` into a
missing field and a `NaN` into `null`, and a limit or an expectation that vanished that way
would be a check the caller believes in and nobody runs. The engine refuses `null`
(`unsupported_request`), and the JavaScript wrappers refuse a request that holds an
`undefined`, a sparse array or a number that is not finite before it is written as JSON.

Binary values are hex (an optional `0x`, either case). Evidence and certificates may instead
be standard base64 with the prefix `base64:`; certificates may be PEM. Values in `expect` are
hex only. TPM fields have their own encodings (§8.4).

### 2.2 Host

```jsonc
{
  "now": 1798070400,            // Unix seconds. The engine has no clock.
  "anchors": {                  // optional: roots in place of the production pins (§4.5)
    "amd_ark_spki_sha256": ["…"],
    "nitro_root_der_sha256": ["…"],
    "intel_root_ca_der": "…hex…"
  },
  "providers": [ { "id": "acme-cloud", "hardware": ["sev-snp"], "binding": { … } } ]   // §9.3
}
```

The JavaScript wrappers default `now` to the machine's clock. The router and the MCP server
take the host from their own configuration and refuse a request that tries to carry one.

### 2.3 Other operations

| Operation | Purpose |
|---|---|
| `inspect` | Read evidence **without verifying it** and list the collateral a verification needs. The answer says `"verified": false`. |
| `providers` | The registry: built-in adapters, then the host's. |
| `workload_digest` | The digest of a `workload/v1` manifest: `{ "manifest": … }` → `{ "value": "…" }` (§8.3). |
| `tls13_exporter` | The RFC 8446 §7.5 exporter from an exporter master secret, for runtimes whose TLS stack exposes the secret but not the exporter (§6). |
| `version` | Engine name and version, the hardware kinds, the pinned roots. |

## 3. The verdict

```jsonc
{
  "ok": false,                              // true only when every check that is not optional passed
  "result": "attestation_rejected",         // ok | attestation_rejected | measurements_changed | workload_digest_* | an error code
  "provider": "aws-nitro",
  "hardware": "nitro",                      // tdx | sev-snp | nitro
  "binding": "fields",
  "trust_anchors": "production",            // "custom" for host root overrides or a verified custom TPM anchor
  "checks": [
    { "name": "quote", "ok": true, "optional": false, "detail": "AWS Nitro signature chain verified up to the pinned root" },
    { "name": "no-debug", "ok": false, "optional": false, "detail": "a debug-mode enclave (PCR0 is zero): …" }
  ],
  "facts": { … },                           // what the verified evidence says (per hardware, §4)
  "measurements": { "pcr0": "…", … },       // the values a measurement policy can name (§7.2)
  "workload_digest": "…",                   // only when ok, and only when a workload was checked (§8.3)
  "error": { "code": "verifier_unavailable", "message": "…", "needs": [ … ] },   // only for error results
  "engine": { "name": "tee-attest-core", "version": "0.1.0" }
}
```

`verify` never throws for bad evidence or a bad request. Those are verdicts.

### 3.1 Checks

Checks run in this order (the binding checks in the order their rule names them). `detail` is
for people; programs read `name`, `ok`, `optional`.

| Name | Runs for | Passes when | May be optional |
|---|---|---|---|
| `quote` | all | the vendor's signature chain on the evidence verifies up to a pinned root (§4) | no |
| `tcb` | TDX, SEV-SNP | TDX: the TCB status is in `allowed_tcb_statuses`, and Intel's collateral is at least as recent as `tdx.min_tcb_evaluation_data_number` when that is set. SEV-SNP: the reported TCB is at least `snp.min_tcb` (no minimum: passes and says so) | yes |
| `no-debug` | all | the guest is not debuggable (TDX attribute bit 0, SNP policy bit 19, Nitro PCR0 all zero). A debug TD never gets this far: the DCAP verification refuses it, so `quote` fails | no |
| `guest-policy` | SEV-SNP | the guest policy, VMPL, guest SVN, product and signer satisfy `policy.snp` | no |
| `nonce` | binding | the evidence commits to `expect.nonce` | no |
| `report-data` | binding | the report data (Nitro: `user_data`) is exactly `expect.report_data` / `expect.user_data` | no |
| `channel-binding` | binding | the evidence commits to `expect.tls_exporter` (§6) | no |
| `signer-binding`, `key-binding`, `tls-observed` | dstack signer binding | SPEC §5.4–§5.7 | no |
| `key-binding` | `fields`, rules | the evidence commits to `expect.public_key` | no |
| `workload` | a binding that commits to a workload digest | the evidence is bound to the digest it names, and that is the pinned one (§8.3) | no |
| `freshness` | Nitro with `max_age_seconds` | the document is not older than allowed and not dated more than 60 s ahead. For other hardware `max_age_seconds` is refused: a quote or report has no timestamp | no |
| `rtmr3`, `compose` | dstack workloads | the event log replays to the quote's RTMR3; the compose hash event matches the app compose (§8.1) | yes |
| `gpu` | near, venice model enclaves | never in this engine (§4.7): it fails unless listed optional | yes |
| `measurements` | all | the measurement policy accepts the software (§7.2) | no |
| `tpm` | canonical TPM evidence or active TPM policy | the TPM quote binds the report and meets the measured-boot policy (§8.4) | no |

At least one binding check (`nonce`, `report-data`, `channel-binding`, `signer-binding`,
`key-binding`) always runs. When the caller gave no expectation the binding can use, a failing
binding check is added: evidence bound to nothing the caller chose could be a replay.

When `quote` fails it is the only check in the verdict. Nothing else in unauthenticated
evidence is worth reporting, and `facts` stays empty.

### 3.2 Result and errors

`result` is decided from the failed, non-optional check names, as in SPEC §6:

| Result | When |
|---|---|
| `ok` | no check failed, or only optional ones |
| `measurements_changed` | only `measurements` failed: genuine hardware, software the policy does not accept |
| `workload_digest_missing` | only `workload` failed: no digest was pinned, or the evidence names none (§8.3) |
| `workload_digest_mismatch` | only `workload` failed: the manifest, the pinned digest and the one the evidence names are not all the same (§8.3) |
| `attestation_rejected` | anything else failed |
| `evidence_malformed` | the evidence cannot be read as what it claims to be |
| `unsupported_request` | the request asks for something that is not offered, or is not well formed |
| `verifier_unavailable` | collateral is missing: `error.needs` says what to fetch (§4.4). Not a rejection; worth retrying |

For the three error results `ok` is false, `checks` is empty and `error` is set. Errors after
bundle preparation retain the selected `hardware`, `binding` and `trust_anchors`.

## 4. Layer 1: hardware verifiers

One trait (`HardwareVerifier`: `kind`, `inspect`, `verify`), one file per kind. A verifier
answers a single question: do these bytes carry the vendor's signature chain up to a pinned
root, at the host's time? It returns facts or one of three failures: rejected (the `quote`
check fails), unavailable (collateral needed) or malformed.

### 4.1 Intel TDX

`dcap-qvl` 0.7.1 with its RustCrypto backend verifies DCAP v4 and v5 quotes: the quote
signature, the QE report and identity, the PCK chain to Intel's SGX root, the CRLs and the
TCB information, all at the host's time. The engine never fetches: Intel's collateral comes in
`collateral.tdx` (§4.4). Quote verification itself is not reimplemented here.

Facts: `quote_version`, `tcb_status`, `advisory_ids`, `tcb_evaluation_data_number`,
`tcb_info_issue_date`, `tcb_info_next_update`, `td_attributes`, `xfam`, `mr_seam`, `mr_td`,
`mr_config_id`, `mr_owner`, `mr_owner_config`, `rtmr0`–`rtmr3`, `report_data`.
Debug: TD attributes bit 0. `dcap-qvl` refuses a debug TD itself, so for TDX a debug guest
fails `quote`.

`tcb_evaluation_data_number` is the lower of the numbers in Intel's TCB info and QE identity,
read after their signatures verified. It says how recent the collateral is that gave the
status (§4.4).

### 4.2 AMD SEV-SNP

The 1184-byte `ATTESTATION_REPORT`, versions 2 to 5 (SEV-SNP ABI). `quote` passes when:

1. the report is signed with ECDSA P-384/SHA-384 over its first 0x2A0 bytes (r and s stored as
   72-byte little-endian) by the leaf key the report names: VCEK, or VLEK;
2. leaf ← ASK (VCEK) or ASVK (VLEK) ← ARK, each signed with RSASSA-PSS/SHA-384 (salt 48), the
   two issuers CA certificates, every certificate inside its validity at the host's time;
3. the ARK's key is a pinned AMD root (§4.5);
4. the leaf certificate is this report's: its TCB extensions equal the reported TCB and, for a
   VCEK, its hardware id equals the chip id (a host that masks the chip id is accepted: the
   signature alone ties the report to the key);
5. a report that names its processor (version 3 and later, by CPUID) names the product of its
   chain; a family and model this engine does not know is rejected, not skipped;
6. the signature algorithm is 1, the policy's reserved bit 17 is set and a signing key is
   named;
7. the VMPL field is 0 to 3. A guest asks for a report at one of those levels; any other value
   is not a report the guest requested, so its report data is not the guest's;
8. no certificate of the chain has a critical extension other than basicConstraints and
   keyUsage, and each names the same signature algorithm outside its signed part as inside.

Milan and Genoa lay the 8 TCB bytes out as `bootloader, tee, -, -, -, -, snp, microcode`;
Turin as `fmc, bootloader, tee, snp, -, -, -, microcode` with an 8-byte hardware id.

Certificates come with the evidence (`certs`, or `cert_table`: the GHCB table Linux returns
beside a report, the `auxblob`), or as collateral (§4.4). Which certificate is which is decided
from the certificates, never from a label or a table GUID.

Facts: `version`, `guest_svn`, `policy`, `policy_flags`, `vmpl`, `platform_info`,
`report_data`, `measurement`, `host_data`, `id_key_digest`, `author_key_digest`, `family_id`,
`image_id`, `report_id`, `report_id_ma`, `chip_id`, `product`, `product_name`, `signer`, the
four TCBs, `cpuid`. For VLEK reports the verified leaf's `csp_id` is a required, nonempty
IA5String (OID `1.3.6.1.4.1.3704.1.5`, [AMD 58369 §3.1](https://docs.amd.com/api/khub/documents/xQu~JcgP~f6ls6rVySZs3w/content#page=13)).
The engine exposes it in `facts.csp_id` after the quote passes. It is absent on VCEK and
from unverified inspection. It identifies the provider's signing domain only.

Not checked: AMD's certificate revocation list for the intermediate (§11).

### 4.3 AWS Nitro Enclaves

The attestation document: a COSE_Sign1 (RFC 9052) over a CBOR payload. `quote` passes when:

1. the document is well-formed CBOR in the strict subset this engine reads: definite lengths
   except for the outer map of the signed payload (some Nitro Sandboxes use a break
   after the last pair). No indefinite lengths in nested values, the COSE envelope
   or the protected header. No duplicate map keys, floats or trailing bytes.
   Depth and size are bounded. Verify the original signed bytes without re-encoding;
2. the protected header says ES384 and marks nothing critical;
3. the payload has `module_id`, `digest` = `SHA384`, a non-zero `timestamp`, 1 to 32 PCRs of
   32, 48 or 64 bytes, `certificate` and a non-empty `cabundle`, with AWS's size limits;
4. `cabundle[0]` is a pinned AWS Nitro root (§4.5), each next certificate is issued and signed
   (ECDSA P-384/SHA-384) by the one before, issuers are CAs within their path lengths (a CA
   whose keyUsage does not allow signing certificates is not one), every key is P-384, the
   last signs `certificate`, all are inside their validity at the host's time, none has a
   critical extension other than basicConstraints and keyUsage, and each names the same
   signature algorithm outside its signed part as inside;
5. the COSE signature verifies with the key of `certificate`.

A Nitro document carries its whole chain, so it needs no collateral. Its enclave certificate
lives about three hours: a verdict is for the host's time, not the document's.

Facts: `module_id`, `digest`, `timestamp_ms`, `pcrs`, `public_key`, `user_data`, `nonce`.
Debug: PCR0 all zero (a debug-mode enclave, whose parent instance can read its console).

[NitroTPM documents](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm-attestation-document-validate.html)
share the commercial AWS root. Their `nitrotpm_pcrs` describe an EC2 instance. The Nitro
enclave parser rejects that field even if the document also carries `pcrs`.

### 4.4 Collateral

Collateral is what a vendor publishes about a platform and signs: Intel's TCB information, QE
identity and CRLs; AMD's VCEK and chain certificates. The engine does not fetch it. When it is
missing the result is `verifier_unavailable` and `error.needs` lists exactly what to get:

```jsonc
[{ "kind": "intel-pcs-tdx", "fmspc": "70a06d070000", "ca": "platform",
   "urls": { "pck_crl": "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der",
             "tcb_info": "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=70a06d070000",
             "qe_identity": "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity?update=standard",
             "root_ca_crl": "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der" } }]

[{ "kind": "amd-kds-vcek", "product": "Milan", "url": "https://kdsintf.amd.com/vcek/v1/Milan/<chip id>?blSPL=3&teeSPL=0&snpSPL=8&ucodeSPL=115" },
 { "kind": "amd-kds-chain", "product": "Milan", "url": "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain" }]
```

The URLs are built by the engine: the hosts are fixed vendor hosts and the parameters are
numbers and hex read from the evidence. A version 2 SEV-SNP report does not name its
processor, so its needs list Milan, Genoa and Turin as candidates. A VLEK certificate cannot
be fetched from AMD by a verifier (`kind: "amd-vlek"`): it comes from the cloud provider with
the evidence.

The caller fetches what is needed and calls again with `collateral`:

- `collateral.tdx`: the object `dcap-qvl` reads (`QuoteCollateralV3`). Binary fields are hex;
  arrays of byte values, as the JavaScript `dcap-qvl` writes them, are also read.
- `collateral.snp_certs`: certificates, PEM or binary, in any order. Both `inspect` and `verify`
  ask for the chain when fewer than two distinct RSA certificates are present.

**Collateral is evidence, not trust.** Every piece is signed by the vendor and verified
against the pinned roots on every call, so whoever fetched, cached or relayed it cannot forge
one: a wrong, altered or expired piece turns a verdict into a rejection. This is what lets a
shared cache (§10.5) serve collateral to browsers and fleets and remove the per-client
requests that make AMD's KDS answer 429.

**What a supplier of collateral can still do is choose which genuine copy to hand over.**
Intel's TCB info and revocation lists stay valid for about thirty days. After Intel publishes
a stricter TCB info, the older one still verifies until it expires, and under it a platform
that Intel now calls out of date still reads `UpToDate`. Nothing in a quote says which copy
was current. Three things bound this:

- the verdict reports `tcb_evaluation_data_number`, `tcb_info_issue_date` and
  `tcb_info_next_update`, so the age of the collateral is visible;
- `policy.tdx.min_tcb_evaluation_data_number` makes `tcb` fail on collateral older than the
  caller knows to exist (Intel publishes the current number);
- a router's cache keeps Intel's documents for at most an hour (§10.5), so an honest router is
  at most that far behind.

AMD certificates do not have this property: a VCEK is for one chip at one TCB, and the report
states the TCB.

### 4.5 Trust anchors

| Vendor | Pin | Value | Checked against |
|---|---|---|---|
| Intel | SGX root CA certificate | compiled into `dcap-qvl` | upstream |
| AMD Milan | ARK SubjectPublicKeyInfo SHA-256 | `9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9` | AMD KDS over TLS, and the `sev` crate's built-in certificates, 2026-12-24 |
| AMD Genoa | ARK SPKI SHA-256 | `429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831` | same |
| AMD Turin | ARK SPKI SHA-256 | `4f125410563a2ab9a50356f9243f6fe0b6f73de98603f53f90339c70e9d7ad08` | same |
| AWS | Nitro root certificate DER SHA-256 | `641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b` | AWS's published fingerprint and root archive, 2026-12-24 |

AMD's VCEK and VLEK chains share one ARK per product, so one pin covers both.

A host may replace a vendor's pins (`host.anchors`), for tests and private deployments. A
replaced pin replaces: the production root of that vendor is then no longer accepted. Every
verdict under a replaced pin says `"trust_anchors": "custom"`, and the surfaces that advise a
caller (§10.7) never call such a verdict safe.

### 4.6 Adding a hardware kind

Implement `HardwareVerifier` in one file under `hardware/`, add it to `VERIFIERS`, give its
measurement names, and add genuine and tampered vectors. The engine, the bindings, the
adapters and every surface then carry it. ARM CCA (a CCA token: COSE over realm and platform
claims) is the next candidate and is not built.

### 4.7 NVIDIA confidential GPUs

GPU evidence is judged by NVIDIA's remote attestation service (NRAS), which signs a JWT about
it. That needs a network call, so it is not in the pure engine: for the dstack model enclaves
of `near` and `venice` the `gpu` check fails here unless the policy lists it as optional. The
`Attestor` of the language packages asks NRAS and verifies its answer against pinned NVIDIA
keys (SPEC §4). Moving that verification into the engine (the JWT and its certificate chain as
collateral, fetched by a host) is designed and not built.

## 5. Layer 2: binding the evidence to the caller

Genuine hardware proves nothing about *this* exchange until the evidence commits to something
the caller chose or observed. Each hardware kind has one field for that: 64 bytes of report
data on TDX and SEV-SNP; `nonce`, `public_key` and `user_data` on Nitro. A **binding** is the
rule that says what those bytes must be.

| Binding | Hardware | Rule | Checks |
|---|---|---|---|
| `raw` | TDX, SEV-SNP | report data = `expect.report_data`, zero padded on the right to 64 bytes | `report-data` |
| `fields` | Nitro | the document's `nonce`, `public_key`, `user_data` equal the expected ones that were given | `nonce`, `key-binding`, `report-data` |
| `channel/v1` | all | §6 | `channel-binding`, `nonce` |
| `workload/v1` | all | §8.3: the channel, the nonce, a 32-byte key and a workload digest | `channel-binding`, `nonce`, `key-binding`, `workload` |
| a rule as data | all | `hash(parts…)`: see below | one per expectation used |
| `dstack-signer` | TDX | SPEC §5.4–§5.7: `sha256(signing address ‖ TLS key) ‖ nonce`. Fixed for `near` and `venice` | `nonce`, `signer-binding`, `tls-observed`, `key-binding` |

A rule given as data is how a provider's own convention is expressed without code:

```jsonc
{ "hash": "sha256",                       // sha256 | sha384 | sha512 | none
  "parts": [ { "utf8": "acme-attest-v1:" }, { "expect": "nonce", "bytes": 32 }, { "hex": "00" }, { "expect": "public_key" } ] }
```

The parts are concatenated and hashed. On TDX and SEV-SNP the value is zero padded to 64 bytes
and compared with the report data; on Nitro it is compared with `user_data`, unpadded. A rule
has 1 to 8 parts and must use at least one of `nonce`, `tls_exporter`, `public_key`: a rule of
constants would accept any evidence that carries them. A part may also name `workload_digest`
(32 bytes, §8.3). It says what runs and not who asked, so it does not count as one of those.

`bytes` fixes the length of an expected value; a request whose value has another length is
`unsupported_request`. **A rule may leave the length of only one `nonce` or `public_key` part
open.** The parts are joined without separators, so with two open lengths the pairs
(nonce ‖ X, key) and (nonce, X ‖ key) give the same hash input, and one report would pass
for two different keys. A constant between them does not help: the values may contain it.
`tls_exporter` and `workload_digest` are always 32 bytes.

Four rules protect the caller from a binding that looks stronger than it is:

- **Every expectation given must be read.** An `expect` value the chosen binding does not use
  is `unsupported_request`. A value the caller believes is checked is checked, or the call is
  refused.
- **An expectation the binding needs and did not get fails its check.** `channel/v1` without
  `tls_exporter` does not fall back to nonce-only.
- **All-zero expected report data fails**, in `raw` and in a rule with hash `none`. That is
  what an unbound report carries.
- **A binding cannot be `null`**, and neither can an expectation (§2.1).

`raw` is exact: the caller computes the expected bytes with whatever transcript rule its own
protocol defines. The engine does not need to know that protocol, which is how a provider
with a private protocol (the `tank` adapter) is served without its rules living here.

## 6. The TLS channel binding (`channel/v1`)

A relay can sit between a caller and an enclave, forward the caller's nonce, and forward
genuine, fresh evidence back. The nonce does not expose it. The TLS connection does: the
caller's connection ends at the relay, the enclave's begins there, and the two have different
keys.

RFC 8446 §7.5 gives both ends of a TLS 1.3 connection the same *exporter*: a secret value
derived from the handshake, different for every connection, that no third party can compute.
RFC 9266 fixes the label for channel binding:

```
tls_exporter = TLS-Exporter("EXPORTER-Channel-Binding", "", 32)
report data  = SHA-512("tee-attest/channel/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce)
```

The enclave's TLS stack ends inside the enclave. For each connection it computes the exporter,
hashes it with the caller's nonce and asks the hardware for evidence over that value (the
report data on TDX and SEV-SNP, `user_data` on Nitro). The caller computes the exporter of its
own end and passes it as `expect.tls_exporter`. With a relay in the middle the two exporters
differ and `channel-binding` fails, though every hardware check passes.

- TLS 1.3 only. Earlier versions' exporters do not bind the handshake without the extended
  master secret extension.
- A browser page cannot use this: `fetch` does not expose the exporter. Server runtimes can
  (Node: `socket.exportKeyingMaterial(32, "EXPORTER-Channel-Binding", Buffer.alloc(0))`;
  rustls: `export_keying_material`). For a stack that exposes the exporter master secret
  instead, the engine's `tls13_exporter` operation derives the value.
- `wasm/test/channel.test.js` runs this over real TLS 1.3 connections: direct evidence
  verifies; the same genuine evidence through a relay that terminates TLS is rejected on
  `channel-binding`; evidence replayed onto a later connection is rejected.

## 7. Policy

```jsonc
{
  "allowed_tcb_statuses": ["UpToDate"],        // TDX. Default as shown
  "optional_checks": ["tcb"],                  // only tcb, rtmr3, compose, gpu may be listed
  "measurements": { "allow": [ { "pcr0": "…", "pcr1": "…", "pcr2": "…" } ] },   // or "any"
  "require_gpu": true,                         // dstack model enclaves (SPEC §4)
  "max_age_seconds": 300,                      // Nitro only: adds the freshness check
  "tdx": {
    "min_tcb_evaluation_data_number": 21,      // refuse Intel collateral older than this (§4.4)
    "allow_zero_rtmr2_uki": false             // explicit opt-in only (§8.3)
  },
  "tpm": {                                    // measured boot (§8.4)
    "required": true,
    "require_event_log": true,
    "pcrs": { "4": "…64 hex…" },
    "expected_pcr4_boot_digest": "…64 hex…"
  },
  "snp": {
    "min_tcb": { "bootloader": 4, "tee": 0, "snp": 22, "microcode": 213 },   // for one product
    "allow_migration_agent": false,            // default false: a migratable guest fails guest-policy
    "require_single_socket": false,
    "min_guest_svn": 0,
    "max_vmpl": 0,                             // default: 0 to 3, as the guest may ask
    "allowed_products": ["Genoa"],
    "allowed_signers": ["vcek", "vlek"]
  },
  "workload_manifest": { "schema": "workload/v1", … }   // the layers the workload is made of (§8.3)
}
```

A limit that cannot be judged is never ignored:

- `max_age_seconds` with a TDX quote or an SEV-SNP report is `unsupported_request`: they
  carry no timestamp, and their freshness comes from the nonce.
- `snp.min_tcb` is for one product. TCB numbers of different products do not compare, and a
  minimum `fmc` on a processor that reports none (Milan, Genoa) fails `tcb`. Name the product
  in `allowed_products` beside it.
- A limit written as `null` is `unsupported_request` (§2.1).

### 7.1 What cannot be turned off

`quote`, `no-debug`, `guest-policy`, every binding check, `workload`, `freshness`, `measurements` and `tpm`
cannot be optional. Listing one is `unsupported_request`.

AMD publishes no TCB status. Without `snp.min_tcb` the `tcb` check passes and its detail says
that no minimum was set; set one to refuse old firmware.

### 7.2 Measurements

The `measurements` check decides whether the *software* is acceptable. It has no default:

- absent: the check **fails**. Silence is not consent to any software.
- `"any"`: passes, and says the measurements are reported, not judged. This proves genuine,
  non-debug hardware bound to the caller, and nothing about which code runs on it.
- `{"allow": [rule, …]}`: passes when one rule matches. A rule is a set of measurement names
  and hex values, all of which must be equal. A rule never matches a value the evidence does
  not have.

| Hardware | Names |
|---|---|
| TDX | `mr_td`, `mr_config_id`, `mr_owner`, `mr_owner_config`, `mr_seam`, `rtmr0`, `rtmr1`, `rtmr2`, `rtmr3` |
| TDX with a dstack workload | also `compose_hash`, `os_image_hash`, `app_id`: empty, and so matching no rule, unless the event log replayed to the quote's RTMR3 (and, for `compose_hash`, the compose check passed) |
| SEV-SNP | `measurement`, `host_data`, `id_key_digest`, `author_key_digest`, `family_id`, `image_id` |
| Nitro | `pcr0` … `pcr31` |

An unknown name, an empty rule or an empty list is `unsupported_request`.

**Some of these values are chosen by somebody other than the hardware, and a rule may not
rest on them alone.** A rule that does is `unsupported_request`:

| A rule that names | must also name | because |
|---|---|---|
| `compose_hash`, `os_image_hash`, `app_id` | all of `mr_td`, `rtmr0`, `rtmr1`, `rtmr2` | they are written into RTMR3 by the guest's own kernel. `mr_td` covers only the firmware; the kernel is in `rtmr1`, the initrd and command line in `rtmr2`, the firmware's view of the virtual machine in `rtmr0`. A host that boots the genuine firmware with its own kernel replays the expected events |
| `mr_config_id`, `mr_owner`, `mr_owner_config` | the same four | the host sets them when it creates the TD. Only a known guest gives them a meaning |
| `host_data`, `family_id`, `image_id` | one of `measurement`, `id_key_digest`, `author_key_digest` | the host sets `host_data`; whoever signed the ID block sets the other two |

`rtmr0` depends on the virtual machine's shape (processors, memory), so a fleet has one rule
per shape. That is the cost of knowing which kernel answered.

## 8. Workload bindings

### 8.1 dstack: RTMR3 and the compose hash

For a dstack workload (the `near`, `venice` and `phala-dstack` adapters, or any canonical
evidence with `event_log` / `app_compose`) two more checks always run, as in SPEC §5:

- `rtmr3`: the runtime event log, replayed, gives the RTMR3 of the verified quote. Only then
  is anything in the log believed.
- `compose`: the `compose-hash` event of that log equals SHA-256 of the app compose the
  provider shows.

With no event log both fail. They are not skipped.

A dstack event is hashed as `type ":" name ":" payload`. A name that contains a colon has the
digest of another name with another payload, so a log with such a name can be read in two
ways without changing RTMR3: a guest that can emit events could present a log in which the
only event still named `app-id` is one it wrote itself. A log with an RTMR3 event name that
contains `:`, or with two RTMR3 events named `compose-hash`, `os-image-hash` or `app-id`, is
malformed: both checks fail and none of the three values is reported.

What the log says is what the guest's kernel wrote. It identifies a workload only in a guest
whose boot chain is pinned (§7.2).

### 8.2 Pinning an image

What "this exact software" means differs per platform, and all of it goes through one door,
the measurement policy:

| Platform | Pin |
|---|---|
| dstack | `mr_td`, `rtmr0`, `rtmr1`, `rtmr2` (firmware, machine shape, kernel, initrd) and, beside them, `compose_hash` (the app); `os_image_hash` and `app_id` as wanted |
| Nitro | `pcr0`, `pcr1`, `pcr2` (image, kernel, application); `pcr8` for a signed image |
| SEV-SNP | `measurement` (the launch digest), or `id_key_digest` for any image its owner signed; `host_data` beside one of them where the platform uses it |
| TDX without dstack | `mr_td`, `rtmr0`–`rtmr3`; `mr_config_id` beside them |

Not built: deriving those values from an artefact (an OCI image digest, an EROFS image with
its dm-verity root hash) so that a policy could name the artefact instead of the measurement.
That needs a per-platform, reproducible measurement calculator and belongs in a build tool
that emits allow rules, not in the verifier.

### 8.3 Content-addressed workloads (`workload/v1`)

A slim base image and the layers loaded over it can be named by their content, without a
package manager in the guest and without a new measurement for every composition.

**The manifest.** `policy.workload_manifest`, a closed object:

```jsonc
{
  "schema": "workload/v1",
  "baseDigest": "…",                                   // SHA-256 of the base
  "layers": [                                          // 1 to 128, lowest first
    { "name": "browser-runtime", "sha256": "…", "bytes": 1048576 }   // bytes may be left out
  ],
  "profileDigest": "…"                                 // may be left out
}
```

Every digest is exactly 64 lowercase hex characters, with no `0x` and no `sha256:`. A name is 1
to 128 of `A-Z a-z 0-9 . _ / @ : + -` and no two layers share one. `bytes` is a whole number
from 0 to 2^53 − 1. Anything else is `unsupported_request`.

**The digest.** SHA-256 over the manifest's RFC 8785 (JCS) form: keys sorted, no whitespace,
fields that were left out not written.

```
{"baseDigest":"…","layers":[{"bytes":1048576,"name":"browser-runtime","sha256":"…"}],"profileDigest":"…","schema":"workload/v1"}
```

The operation `workload_digest` computes it. Each surface has a helper for it, which gives the
64 characters or fails, a malformed manifest included:

| Surface | Helper |
|---|---|
| Rust | `tee_attest_core::compute_workload_digest(&WorkloadManifest) -> Result<String, VerifyError>` |
| JavaScript | `computeWorkloadDigest(manifest): string` from `@tzarebczan/tee-attest/universal`; throws `EngineError` |
| WebAssembly | `engine.computeWorkloadDigest(manifest): string` on an `Engine`; throws `EngineError` |
| Python | `UniversalEngine.compute_workload_digest(manifest) -> str`; raises `UniversalEngineError` |
| Go | `(*universal.Engine).ComputeWorkloadDigest(ctx, manifest) (string, error)` |

Python and Go also refuse an engine answer that is not 64 lowercase hex characters. The engine
hashes the manifest, not the layers: whoever builds or mounts a layer checks its bytes.

**The binding.** The guest commits to the digest in its evidence (the report data; on Nitro,
`user_data`), as browser-tee guests do:

```
SHA-512("browser-tee/workload/v1" ‖ 0x00 ‖ tls_exporter ‖ nonce ‖ public_key ‖ workload_digest)
```

`public_key` is the session's 32-byte X25519 or Ed25519 key. Every adapter that takes canonical
evidence, and `aws-nitro` and `phala-dstack`, offers this rule; `browser-tee` offers no other. A
provider with its own convention names `workload_digest` in a rule (§5). To this rule the digest
is 32 opaque bytes: a container image digest can stand there as well as a manifest's.

**The check.** Three values must be one: the digest the caller pins (`expect.workload_digest`),
the manifest's, and the one the guest says it runs (`evidence.workload_digest`). The caller gives
one or both of the first two. The hash is computed over the guest's value, so the binding checks
say whether the evidence commits to what the guest named, and `workload` whether that is what was
pinned:

| | `workload` | Result when nothing else failed |
|---|---|---|
| neither a digest nor a manifest was given | fails | `workload_digest_missing` |
| the evidence names no digest | fails | `workload_digest_missing` |
| the manifest's digest is not the pinned one | fails | `workload_digest_mismatch` |
| the evidence names another digest | fails | `workload_digest_mismatch` |
| the evidence is not bound to the digest it names | fails, with the binding checks | `attestation_rejected` |

`verdict.workload_digest` is set only when the verdict is ok. A digest or a manifest under a
binding that does not read it is `unsupported_request`. A manifest never makes up for hardware
evidence: when `quote` fails it is the only check.

**The digest is the guest's word.** The guest's software computes the report data, so a foreign
guest on genuine hardware can write any digest. It means something only in a guest that is
itself pinned. As in §7.2, a request that checks a workload is therefore
`unsupported_request` under `"any"`, and every `allow` rule must pin a guest:

| Hardware | A rule pins a guest when it names |
|---|---|
| TDX | all of `mr_td`, `rtmr0`, `rtmr1` and `rtmr2` |
| SEV-SNP | one of `measurement`, `id_key_digest`, `author_key_digest` |
| Nitro | one of `pcr0`, `pcr8` |

A value of all zero does not count. It is what the hardware reports for something that is not
there: `id_key_digest` without an ID block, `pcr8` of an image nobody signed, `pcr0` of a
debug-mode enclave. Every guest without that thing has it. Beside a value that does count it is
allowed.

**Unified Kernel Image (UKI) exception on TDX (`policy.tdx.allow_zero_rtmr2_uki`).** When firmware
boots a single UKI PE binary directly (such as GCP C3 Intel TDX with `dm-verity` and an embedded
kernel command line), `rtmr1` measures the entire PE binary (kernel + initrd + cmdline + root hash)
and `rtmr2` stays all zeros. A caller may opt in with `policy.tdx.allow_zero_rtmr2_uki: true`
(default `false`). Even then, `mr_td`, `rtmr0` and `rtmr1` must remain pinned and non-zero, and
`rtmr2` must still be **explicitly pinned** (to `"00…00"`) so a non-zero `rtmr2` from a two-stage
boot or injected command line is rejected.

At least one rule must pin a guest of the hardware the evidence is for. Rules for other hardware
may stand beside it, so that one policy serves several clouds: each names a measurement this
hardware does not have and so never matches here (§7.2). A policy with only such rules is
`unsupported_request`.

**And it is worth what those measurements cover.** If they do not reach the filesystem the
layers are loaded from (dm-verity, with the root hash in the measured command line), whoever can
change that disk keeps the measurements and claims any digest. On Google Cloud the SEV-SNP launch
measurement covers the firmware only. The engine cannot see this: it is a property of the image.

### 8.4 TPM 2.0 measured-boot binding (`evidence.tpm` / `policy.tpm`)

For AMD SEV-SNP (or Intel TDX / bare-metal) hosts where the firmware launch measurement does not
cover the guest OS image or UKI directly, evidence may include `evidence.tpm`:
`{ message, signature, ak_cert, cert_chain?, pcrs, event_log? }` from a TPM 2.0 resource manager
(`/dev/tpmrm0`). `message`, `signature` and `event_log` use standard base64 **without** a
`base64:` prefix; `ak_cert` and each `cert_chain` entry are PEM or bare base64 DER. PCRs map
quoted decimal indices to 64 hex digits (SHA-256, no `0x`).

The engine runs `tpm` after `measurements` whenever canonical evidence supplies a non-null
`tpm` or the policy requires one. A null `evidence.tpm` counts as absent. Provider-specific
formats such as `phala-dstack` do not supply a TPM quote even if an extra field names one. `required: true`, a nonempty `pcrs`, `require_event_log: true` or an
`expected_pcr4_boot_digest` each requires a quote. Missing required evidence fails `tpm`.
Either trust selector also requires a quote. `ak_spki_sha256` and `root_ca_pem` are mutually
exclusive and mark a successful verdict as using custom trust. Null pins are invalid.
Null TPM policy fields produce `unsupported_request`. Conflicting anchors and boot digests
without a final PCR 4 pin fail the `tpm` check (`attestation_rejected` on otherwise valid
evidence). A supplied canonical quote is never optional:

- `TPMS_ATTEST.qualifying_data` must equal `SHA-256(hardware_report_bytes)` (anti-splice binding).
- `TPMT_SIGNATURE` (ECDSA P-256/SHA-256 or RSASSA/SHA-256) must verify under the AK certificate.
- The signed PCR selection and digest must match the supplied PCRs. Every `policy.tpm.pcrs`
  pin must be present and match.
- `policy.tpm.ak_spki_sha256` pins the AK key directly instead of checking its certificate chain
  (`facts.tpm.trust_anchor: "pinned-ak"`). Otherwise the chain must validate at `host.now` under
  `policy.tpm.root_ca_pem` (marks `trust_anchors: "custom"` on success) or, by default, the
  embedded Google Cloud EK/AK Root CA (GCP Shielded VM).
- When `event_log` is provided (or `policy.tpm.require_event_log: true`), the TCG2 crypto-agile
  (`Spec ID Event03`) log must replay cleanly against every quoted SHA-256 PCR (including
  `StartupLocality` on PCR 0), and PCR 4 `EV_EFI_BOOT_SERVICES_APPLICATION` digests are checked
  against `policy.tpm.expected_pcr4_boot_digest` when pinned.

A passing check supplies `facts.tpm` with `verified: true`, `trust_anchor`, `ak_subject_cn`,
`ak_spki_sha256`, the quoted `pcrs`, `event_log_verified`, `event_count` and `pcr4_boot_digests`.
Only **quoted** PCRs are authenticated by replay. `expected_pcr4_boot_digest` requires a matching log
entry and PCR 4 in the quote. The engine reports no PCR 4 digests for an unquoted PCR 4.
A boot digest requires a reviewed final `policy.tpm.pcrs["4"]` pin. Event labels by themselves
are unauthenticated. Every selection must include at least one PCR in 0..23. Even a pinned AK
must be a valid signing end entity without unsupported critical extensions. This is not an AK
revocation service or independent proof that the TPM and TEE are co-located.
An unquoted log entry is not proof of measured boot. `inspect` verifies none of this.

### 8.5 browser-tee on AWS

Select `provider: "browser-tee"` and require `workload/v1` (§8.3). The caller supplies a fresh
`expect.nonce`, its own TLS connection's `expect.tls_exporter`, the session's
`expect.public_key` and a reviewed `expect.workload_digest`. Require a passing verdict,
production trust anchors and the hardware selected before connecting. Do not retry with a
weaker binding. The following AWS browser paths have offline coverage only.

- **[EC2 SEV-SNP](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/snp-attestation.html).**
  Supply `evidence.snp.report`, `evidence.snp.cert_table` (or `certs`) and
  `evidence.workload_digest`. The binding goes in `REPORT_DATA`. For shared tenancy require
  `policy.snp.allowed_signers: ["vlek"]`. Obtain the VLEK with the evidence. The ASVK and ARK
  may be supplied as `collateral.snp_certs`. Check `facts.csp_id` against an independently
  reviewed exact value before attributing the signer to AWS. There is no built-in mapping to
  AWS, an account, a Region or an instance. Dedicated Hosts use VCEK and need a separate policy.
  A launch pin that covers only the firmware leaves the operating system and browser unverified.
  Require a trusted measured boot path through the kernel, command line and root filesystem
  before trusting the digest. With §8.4, set `policy.tpm.required` and pin the boot measurements.
  The synthetic test AK demonstrates the binding only. It supplies no AWS boot trust anchor.
- **[Nitro Enclaves](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html).**
  Supply `evidence.nitro.document` and `evidence.workload_digest`. The Nitro Security Module
  (NSM) must sign the full 64-byte binding in `user_data`. Pin reviewed PCR0, PCR1 and PCR2
  in one allow rule and set `policy.max_age_seconds`. A genuine NSM document with only
  a nonce cannot establish the browser session. The checks reject a debug image.
  [Confidential Nitro Sandboxes](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitro-sandboxes-attestation.html)
  also use NSM but have different PCR0 inputs. Keep their pins separate and have the measured
  initrd verify any filesystem it mounts. There is no live sandbox fixture here.

## 9. Layer 3: provider adapters

An adapter is one file with one job: read a provider's evidence into a bundle. It declares
the hardware kinds it accepts and the bindings it offers (the first is its default). It
cannot skip, add or weaken a check.

```rust
pub trait ProviderAdapter {
    fn info(&self) -> ProviderInfo;                                // id, hardware, bindings, evidence shape, known gaps
    fn bundle(&self, request: &Request) -> Result<Bundle, VerifyError>;
}
```

### 9.1 Built in

| Id | Hardware | Evidence | Bindings (default first) | Status |
|---|---|---|---|---|
| `near` | TDX | `{ role: "gateway" \| "model", report }`: one enclave's report as NEAR AI returns it | `dstack-signer` | supported |
| `venice` | TDX | `{ role: "model", report }` | `dstack-signer` | supported |
| `phala-dstack` | TDX | `{ quote, event_log, app_compose }` as the dstack guest agent returns them | `raw`, `channel/v1`, `workload/v1`, rule | preview |
| `gcp-cvm` | TDX, SEV-SNP | canonical | `raw`, `channel/v1`, `workload/v1`, rule | preview |
| `aws-nitro` | Nitro | `{ document }` | `fields`, `channel/v1`, `workload/v1`, rule | supported |
| `tank` | TDX, SEV-SNP | canonical | `raw`, `channel/v1`, `workload/v1`, rule | preview |
| `sandbox` | TDX, SEV-SNP, Nitro | canonical, fetched over the TLS connection being bound | `channel/v1`, `workload/v1`, rule | preview |
| `browser-tee` | TDX, SEV-SNP, Nitro | canonical, with `workload_digest` | `workload/v1` | preview |
| `custom` | TDX, SEV-SNP, Nitro | canonical | `raw` (Nitro: `fields`), `channel/v1`, `workload/v1`, rule | supported |

"Supported" means genuine evidence of that provider or hardware is in the shared vectors and
verifies against the production pins. "Preview" means the adapter is built and tested with
genuine evidence of the same format from elsewhere, or with synthetic evidence; the `gaps` of
each adapter, listed by `providers` and in [PROVIDERS.md](PROVIDERS.md), say exactly which.

### 9.2 Canonical evidence

```jsonc
{ "tdx":   { "quote": "…" } }                                              // exactly one of the three
{ "snp":   { "report": "…", "certs": ["…"], "cert_table": "…", "product": "Milan" } }
{ "nitro": { "document": "…" } }
// with tdx only: "event_log": […], "app_compose": "…"   → a dstack workload (§8.1)
// with any: "workload_digest": "…"   → the workload the guest says it runs (§8.3)
// with any: "tpm": { "message": "…", "signature": "…", "ak_cert": "…", "pcrs": { … }, … } (§8.4)
```

Evidence with two kinds, or with a field this shape does not have, is `evidence_malformed`.

### 9.3 Registering a provider

A host adds a provider as data, without code:

```jsonc
{ "id": "acme-cloud", "title": "Acme Confidential Cloud", "hardware": ["sev-snp"],
  "binding": { "hash": "sha512", "parts": [ { "utf8": "acme/v2" }, { "expect": "tls_exporter" }, { "expect": "nonce" } ] },
  "dstack": false, "gaps": ["…"] }
```

It takes canonical evidence. At registration the fixed binding must work on every hardware
kind listed (§5). A request cannot change it. An id
is 2 to 40 of `a-z`, `0-9`, `-` and cannot be a built-in id, so nobody can shadow `near`.

A provider whose evidence needs real parsing gets an adapter file in `providers/` and vectors.

## 10. Layer 4: surfaces

Every surface is the same engine behind another door. None adds trust and none can turn a
failed check into a pass.

### 10.1 Rust

`tee-attest-core` (`rust/core`): `verify(&Request, &Host) -> Verdict`, `inspect`,
`list_providers`, and `call_json(op, input)`, the JSON form every other surface uses. No
async, no network, builds for `wasm32-unknown-unknown`. The `tee-attest` crate re-exports it
as `tee_attest::universal`.

### 10.2 WebAssembly

`wasm/` builds the core to one module with **no imports** and three functions:

```
tee_attest_alloc(len) -> ptr
tee_attest_free(ptr, len)
tee_attest_call(op, op_len, input, input_len) -> (ptr << 32) | len     // UTF-8 JSON in and out
```

No imports means no `wasm-bindgen` glue and, more to the point, nothing the module could call:
it cannot reach a network, a clock or a random source whatever host runs it. A test fails if an
import ever appears, and the JavaScript wrapper refuses to instantiate a module that has one.
A panic aborts (a trap): the wrapper raises an error, never a verdict, and drops the instance.

`@tzarebczan/tee-attest-wasm` (`wasm/js`) wraps it: `Engine.load()`, `engine.verify(request,
host?)`, `inspect`, `providers`, `tls13Exporter`. It is written for browsers, Cloudflare
Workers (entry `./workerd`, which imports the compiled module), Node, Deno and Bun, and uses
nothing but `WebAssembly`, `TextEncoder` and workers. Which of those it was actually run on is
in §12.

### 10.3 Parallel verification

`VerifierPool` runs batches on workers (`worker_threads` in Node, Web Workers elsewhere). The
compiled module is sent to each worker once; each worker has its own instance.

| Mode | How | Needs |
|---|---|---|
| `workers` | each call is posted to a free worker | nothing: works in every page, no special headers |
| `shared` | a batch's inputs are laid out once in a `SharedArrayBuffer`; workers claim them with `Atomics`, so no thread hands work out | `SharedArrayBuffer`: a page must be cross-origin isolated (COOP and COEP headers). Always there in Node |
| `inline` | no workers; calls run on the calling thread | nothing (Cloudflare Workers) |

`auto` picks `shared` where it can be used and `workers` otherwise. A worker that dies, or an
engine that traps, never yields a passing verdict: its items come back `verifier_unavailable`.

`wasm/e2e/browser.mjs` runs every vector in Chromium twice: on a page with no special headers,
where the pool must come up as `workers`, and on a cross-origin isolated page, where it must
come up as `shared`. `wasm/e2e/runtime.mjs` runs every vector through all three modes on
Node, Bun and Deno.

WebAssembly threads proper (one instance with shared memory, a Rust thread pool inside) were
not used: they need a nightly toolchain and cross-origin isolation everywhere, for no gain
over one instance per worker when each verification is independent.

### 10.4 JavaScript

`js/src/universal/` is a second implementation of the engine in TypeScript on `@noble/curves`,
`@noble/hashes`, WebCrypto and the JavaScript `dcap-qvl`, exported as `universal` from
`@tzarebczan/tee-attest`. It exists so that two implementations must agree: its tests run
every shared vector and compare each verdict with the WebAssembly engine's.

One exception: `verify` and `inspect` calls containing `evidence.tpm` or `policy.tpm` run in
full on the Rust engine (§10.2). The JavaScript package loads a local ESM chunk embedding the
committed module and byte ABI. It passes the original JSON call, including host time, roots,
registered providers and collateral, and returns the core's answer without merging checks.
If WebAssembly cannot run, the result is `verifier_unavailable` without collateral needs;
there is no fallback that drops TPM. Calls without these fields still run without WebAssembly.

### 10.5 Router: HTTP API and collateral cache

`router/` is one Web-standard fetch handler: `(Request) => Promise<Response>`, written
against Web APIs only. It is tested on Node and, through its Worker entry, on Cloudflare's
runtime (workerd).

| Route | Does |
|---|---|
| `POST /v1/verify` | `{ request, receipt? }` → `{ verdict, collateral, receipt? }`. Missing collateral is fetched through the cache and the evidence judged again. `collateral` says where it came from: `request`, `fetched`, `cache` or `none` |
| `POST /v1/collateral` | `{ request: { provider, evidence } }` → the collateral that evidence needs, so a browser can verify locally without talking to Intel or AMD. Verifies nothing |
| `GET /v1/collateral?url=<encoded-vendor-url>` | the original bytes and Intel issuer-chain headers of one allowlisted vendor document for local verification |
| `GET /v1/providers` | the registry |
| `GET /v1/keys` | the receipt keys (JWKS) |
| `GET /v1/stats` | counters: cache hits and misses, shared requests, cooldowns, verdicts by result |
| `GET /healthz` | the engine's version |

A verdict is answered with 200 whatever it says, a rejection included: the caller reads
`verdict.ok`. For POST, only `verifier_unavailable` is a 503, with `Retry-After`. A body over 2 MiB is
refused with 413.

The router caches vendor answers by URL. For POST, AMD certificates stay cached for 30 days and Intel's
answers for up to an hour. TCB info and QE identity JSON are also capped
at their `nextUpdate`. Binary CRLs use the hourly TTL. The engine checks expiration on
every verification, including cache hits. Concurrent requests for the same canonical URL
share one cache lookup, upstream refresh and cache write. Cache reads and writes time out
within one second. An abandoned request can only be joined until its deadline. A vendor's
429 or any 5xx response starts or extends a cooldown during which that host is not contacted.
Callers without a usable cached answer get 503 and `Retry-After`. Upstream concurrency per
host is capped. A fleet behind one router asks AMD for a given VCEK once.
Because collateral is evidence (§4.4), the cache needs no trust: a poisoned entry can only
cause a rejection. The single flight and the limits live in one process or one Worker isolate;
the cache itself can be shared (a KV namespace on Workers).

POST fetches only URLs the engine derives from evidence. Raw GET accepts exactly one `url`
from the [router allowlist](../router/README.md#raw-collateral) for AMD VCEK certificates,
chains and CRLs, Intel PCS v4 and Intel SGX CA files. Invalid targets return 400 before any
fetch. GET lowercases Intel hex query values and AMD chip IDs before caching or fetching.
It checks framing and size and leaves signature verification to the caller. During cooldown,
GET may serve stale answers within the [documented limits](../router/README.md#raw-collateral)
with `Cache-Control: no-store`. Intel JSON must still be before `nextUpdate` when returned,
including after a cache write. Both methods use HTTPS on the three
vendor hosts, follow no redirects and share host cooldowns. A request cannot supply the time
or a trust anchor. The router has no authentication or request rate limit of its own.

### 10.6 Signed receipts

On request the router signs its verdict: a compact JWS (EdDSA, Ed25519) over the result, the
check outcomes, the measurements, the verified workload digest (`null` when none was), the expected values and hashes of the evidence and request.
Passing VLEK receipts also sign `csp_id` separately from measurements. If a caller requires
that identity, it must reject a missing or unexpected value in the signed payload.
A receipt is the **router's** statement. Relying on one means trusting whoever runs that
router and holds its key; to trust nobody, verify locally. A receipt for a rejected verdict is
signed too, and says `ok: false`.

### 10.7 MCP server

`mcp/` (`tee-attest-mcp`) serves the Model Context Protocol over stdio and Streamable HTTP, so
an agent can check an enclave, sandbox or endpoint before it sends secrets.

| Tool | Does |
|---|---|
| `verify_enclave` | the universal request (§2.1), with collateral fetched as needed |
| `verify_attestation` | the same with its fields at the top level and `expected_workload_digest` and `workload_manifest` beside them; with either, `workload/v1` is the default binding (§8.3) |
| `verify_quote` | raw hardware evidence of one kind, through `custom` |
| `verify_provider` | a live check of a provider with a public attestation API (`near`, `venice`) |
| `list_providers` | the registry, with each provider's evidence shape and known gaps |

Every verdict comes with `safe_to_send_secrets`, which is true only for `ok` under production
trust anchors, and a text that starts with `VERIFIED` or `NOT VERIFIED — do not send secrets`.
The time and the trust anchors come from the server's configuration, never from a tool call.

Stdio applies the concurrency limit between messages, including within a single input
chunk, and pauses dispatch while stdout is backpressured. The live provider deadline
cancels network requests and prevents a cancelled attempt from starting a pin commit.

### 10.8 Python and Go

The `python/` and `go/` packages implement SPEC.md. They get the universal engine by hosting
the same WebAssembly module: it has no imports, so a host needs nothing but memory access.

| | Host | Where | How to get it |
|---|---|---|---|
| Python | `wasmtime` | `tee_attest.universal.UniversalEngine` | the optional extra `tee-attest[universal]`; importing `tee_attest` does not load it |
| Go | `wazero` (no cgo) | the nested module `go/universal` | its own `go.mod`, so the main module gains no dependency |

Both refuse a module that has imports or exports anything but the engine's memory and three
functions, both drop the instance after a trap, and neither ever builds a verdict of its own:
when the engine cannot answer, the call fails. Neither package ships the module file yet: the
caller gives its path or bytes (`wasm/pkg/tee_attest.wasm` in a checkout).

## 11. Security properties and what is not checked

Holds by construction and is tested:

- The engine cannot reach outside itself (no imports; test on the module's import section).
- The time and the trust anchors never come from a request (closed schemas; router and MCP
  tests).
- Collateral cannot be forged, and expired or foreign collateral is rejected (vectors with
  forged, expired and foreign collateral; router test with a poisoned cache). A supplier can
  still pick an older copy that has not expired: §4.4 says what bounds that.
- An engine failure is never a pass (trap tests in the wrapper and the pool).
- A custom trust anchor is visible in every verdict and never called safe.
- A check the caller wrote is run or the call is refused: unknown fields, `null`, an
  expectation the binding does not read, a limit the hardware cannot be held to, and a
  measurement rule that rests on a value the host or the guest chose (§2.1, §5, §7).

Not checked, written down rather than hidden:

- **AMD revocation.** The engine does not check AMD's CRL for the ASK/ASVK. Raw GET can supply the VCEK CRL.
- **TDX TCB statuses other than `UpToDate`** are exercised only through policy: every vector's
  platform is up to date. A debug TD and the dstack cases are covered by quotes signed under a
  chain shaped like Intel's and a host that pins it (§12); under Intel's own root only
  genuine quotes exist.
- **RSASSA-PSS parameters** in AMD's certificates are not compared with the expected ones:
  verification is fixed at SHA-384 with a 48-byte salt, so other parameters do not verify.
- **The engine sets no limit on the size of a request.** Work grows about linearly with it
  (thousands of extra certificates or log events cost seconds). A surface that takes requests
  from strangers must cap the body; the router does (§10.5).
- **NVIDIA GPU evidence** is outside the pure engine (§4.7).
- **What a workload digest rests on.** The engine checks that the guest is pinned, not that the
  pinned measurements cover the disk its layers come from (§8.3).
- **Google Cloud, Phala Cloud, Tank, sandbox and browser-tee evidence** in the vectors is genuine evidence
  of the same hardware formats recorded elsewhere, or synthetic. Separately, live GCP C3 and
  N2D browser-tee v023 guests passed native workload/v1 verification. The TPM fixture in
  `rust/core/tests` was captured on N2D.
- **Nitro freshness** is judged only when the policy sets `max_age_seconds`; the certificate
  validity (about three hours) always is.
- **Launch endorsements** (Google's signed firmware reference values, AMD ID blocks beyond
  their digests) are not read: pin measurements.

## 12. Conformance: the shared vectors

`spec/vectors/universal/` holds one file per area: `snp.json`, `nitro.json`, `tdx.json`,
`bindings.json`, `providers.json`, `workload.json`. A vector is one engine call and the answer the spec demands:

```jsonc
{ "name": "real-milan-tampered-measurement", "description": "One bit of the launch measurement changed after signing.",
  "op": "verify",                           // default; or inspect | providers | tls13_exporter | workload_digest
  "request": { … }, "host": { "now": 1798070400 },
  "expect": { "result": "attestation_rejected",
              "checks": [["quote", "fail"]],          // every check, in order: pass | fail | optional
              "hardware": "sev-snp", "binding": "raw", "trust_anchors": "production",
              "facts": { … }, "measurements": { … },   // these must be exactly so
              "needs": [ … ] } }                       // for verifier_unavailable and inspect
```

- `real-*` vectors use **genuine evidence** verified against the **production pins**: an AMD
  Milan report with AMD's certificates, AWS Nitro documents from production-mode and debug-mode
  enclaves, and TDX quotes with Intel's collateral. Sources and licences:
  [vectors/universal/real/SOURCES.md](vectors/universal/real/SOURCES.md).
- `synthetic-*` vectors (and the evidence in `bindings.json` and part of `providers.json`) are
  in the real formats, signed by throwaway chains whose private keys were discarded. Their
  hosts pin those chains, so their verdicts say `trust_anchors: "custom"`. One vector per
  family shows the same evidence rejected under the production pins. A synthetic TDX quote is
  a genuine quote's TD report with fields changed, signed again under a chain shaped like
  Intel's: that is how a debug TD, a foreign kernel and a relabelled dstack event log are
  shown, which no genuine quote at hand carries.
- Tampered and malformed cases are derived from both kinds.

382 vectors: `snp.json` 76, `nitro.json` 60, `tdx.json` 31, `bindings.json` 39,
`providers.json` 44, `workload.json` 132. 301 of them demand an answer other than `ok`.

Expectations are written by hand in `js/e2e/universal-vectors.ts` and the generator refuses to
write a file when the engine disagrees with one. Every implementation runs every vector:

| Implementation | Test | Also |
|---|---|---|
| Rust core, native | `rust/core/tests/vectors.rs` | unit tests for CBOR and the exporter (RFC 8448) |
| WebAssembly on Node | `wasm/test/vectors.test.js` | import section, traps, the three pool modes, requests JSON would weaken, TLS end to end |
| WebAssembly in Chromium | `wasm/e2e/browser.mjs` | an ordinary page (`workers`) and a cross-origin isolated page (`shared`) |
| WebAssembly on Bun and Deno | `wasm/e2e/runtime.mjs` | all three pool modes |
| Python (`wasmtime`) | `python/tests/test_universal.py` | a module with imports or other exports is refused; a trap is an error |
| Go (`wazero`) | `go/universal/vectors_test.go` | the same |
| JavaScript | `js/test/universal.test.ts` | verdict-for-verdict comparison with WebAssembly, byte-flip mutations |
| Router | `router/test/` | every vector over HTTP, cache, single flight, 429 cooldown, a poisoned cache, receipts; the Worker entry under workerd (Miniflare); opt-in live run against Intel PCS and AMD KDS |
| MCP | `mcp/test/` | the official MCP client over stdio and HTTP |

A change to this contract changes the core, the vectors and this document together.

## 13. Notes on the foundations, and what is not built

**What "audited" means here.** The engine's cryptography is the RustCrypto project's crates
and `dcap-qvl`, not code written in this repository. That is the strongest statement that can
be made truthfully. By the crates' own documentation, at the versions pinned in
`rust/core/Cargo.toml`:

| Crate | Used for | Independent audit |
|---|---|---|
| `p384`, `ecdsa` | SEV-SNP report and Nitro signatures | none: their READMEs say the arithmetic "has never been independently audited" |
| `p256` (through `dcap-qvl`) | TDX quote signatures | none, same statement |
| `rsa` | AMD's ARK and ASK signatures (verification only) | audited in 2019; its README says the code has diverged since. RUSTSEC-2023-0071 (Marvin) concerns private-key operations, which this engine never performs |
| `sha2`, `sha3`, `hkdf`, `x509-cert`, `der` | hashing, exporter, certificate parsing | no audit is claimed by their documentation |
| `dcap-qvl` | TDX quote verification | no audit is claimed by its documentation |

So the requirement "zero unaudited cryptography" is **not met by any pure-Rust stack that
builds for `wasm32-unknown-unknown` today**, this one included, and this document does not
claim it. What the repository does guarantee and test: no primitive is implemented here, the
engine uses no `unsafe`, it only ever verifies with public keys (no secret-dependent
operation exists in it to leak through timing), and every accept/reject decision is pinned by
vectors that include genuine vendor evidence, run by two independent implementations (this
engine and the JavaScript port on the audited `@noble` libraries) that must agree. Raising the
bar further means one of: commissioning an audit of the pinned crates and this engine's
parsing code; or building server-side surfaces against a validated library (`aws-lc-rs`),
which does not build for the browser target. Neither is done.

**Blood.** [`anomalyco/blood`](https://github.com/anomalyco/blood) is an early, pre-alpha
language whose own documentation says its cryptography is unaudited and must not be used in
production. It is therefore not part of any verifier here. A `blood/` directory may later hold
a port of the engine as a **benchmark and conformance target only**: it would run the shared
vectors of §12 and report its speed and size beside the Rust build, it would never be
published as a verifier, and no surface in §10 would load it. Its acceptance test is the same
as for any port: every vector, verdict for verdict. It is not built.

Designed and not built:

| Item | Where |
|---|---|
| ARM CCA verifier | §4.6 |
| NVIDIA GPU verification inside the engine | §4.7 |
| OCI / EROFS artefact to measurement | §8.2 |
| The module file inside the Python wheel and the Go module (both take a path today) | §10.8 |
| A version 3 pin record for SPEC.md that pins the kernel registers | SPEC §13 |
| AMD CRL check | §11 |
| Evidence captured on Google Cloud, Phala Cloud, Tank Machines and a real sandbox | §11 |
| The Blood benchmark target | above |
