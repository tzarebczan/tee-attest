# Genuine evidence used by the universal vectors

Everything in this directory was produced by real vendor hardware or a real vendor service.
The vector generator (`js/e2e/universal-vectors.ts`) reads these files; nothing here is
edited by hand. Tampered cases are made from them by the generator, in memory.

| File | What it is | From | Licence |
|---|---|---|---|
| `amd-milan-report.hex` | A SEV-SNP attestation report (version 2, 1184 bytes) signed by the VCEK of an AMD Milan processor | [`virtee/sev`](https://github.com/virtee/sev) 6.3.0, `tests/certs_data/report_milan.hex` | Apache-2.0 |
| `amd-milan-vcek.pem` | The VCEK certificate of that processor at that TCB | `virtee/sev` 6.3.0, `tests/certs_data/vcek_milan.der`, converted to PEM | Apache-2.0 |
| `amd-turin-vcek.pem` | A VCEK certificate of an AMD Turin processor (used as "a real certificate that is not this report's") | `virtee/sev` 6.3.0, `tests/certs_data/vcek_turin.der`, converted to PEM | Apache-2.0 |
| `amd-milan-cert-chain.pem`, `amd-genoa-cert-chain.pem`, `amd-turin-cert-chain.pem` | AMD's ASK and ARK certificates per product | AMD KDS, `https://kdsintf.amd.com/vcek/v1/{Milan,Genoa,Turin}/cert_chain`, fetched 2026-12-24 | AMD's public certificates |
| `nitro-evervault-beta-valid.b64` | An AWS Nitro attestation document from a production-mode enclave, 2022-10-13 (base64 of the COSE_Sign1) | [`evervault/attestation-doc-validation`](https://github.com/evervault/attestation-doc-validation), `test-data/beta/valid-attestation-doc-bytes` | Apache-2.0 |
| `nitro-evervault-beta-debug.b64` | A document from a debug-mode enclave, 2022-10-12 | same repository, `test-data/beta/debug-mode-attestation-doc-bytes` | Apache-2.0 |
| `nitro-evervault-valid.b64` | A document from a debug-mode enclave (PCR0 to PCR2 are zero), 2023-09-18 | same repository, `test-data/valid-attestation-doc-base64` | Apache-2.0 |
| `intel-collateral.json` | Intel's collateral for the three TDX quotes of `spec/vectors/live-near.json` and `live-venice.json`: TCB information, QE identity, PCK CRL, root CA CRL, with Intel's signatures and issuer chains | Intel PCS, `https://api.trustedservices.intel.com`, fetched 2026-12-24 with `@phala/dcap-qvl` 0.7.1 | Intel's public collateral |

The TDX quotes themselves are the ones already recorded in `spec/vectors/live-near.json` and
`spec/vectors/live-venice.json` (2026-12-03).

## What the vectors assume about time

Evidence is judged at the `host.now` each vector carries, so the vectors do not expire:

- AMD: 2026-12-24T00:00:00Z. The Milan VCEK certificate is valid from 2023-04-03 to 2030-04-03.
- Nitro: a few seconds after each document's own timestamp. A Nitro enclave certificate lives
  about three hours.
- TDX: `fetched_at` of `intel-collateral.json`. Intel's TCB information is valid for 30 days
  from its issue date.

## Roots these were checked against

The AMD ARK of each chain file has the SubjectPublicKeyInfo hash pinned in
`rust/core/src/trust.rs`, and is byte for byte the ARK built into `virtee/sev` 6.3.0. The
Nitro documents chain to the AWS Nitro Enclaves root whose DER hash is pinned there and
published by AWS. UNIVERSAL §4.5 lists the pins.

## SHA-256 of the files

```
e6ecc853fa56d3170a624d40851f98a1036f974b50204ea69e6aec91d777aca3  amd-genoa-cert-chain.pem
22e62f8d2c21a156470145fc75f7b5a377cb053ced3e97f0bd3f8d8ca5941ce6  amd-milan-cert-chain.pem
dd2f4ff4f487adfe7973087adb3e19454077a482812b9bba61b20785c94ec22a  amd-milan-report.hex
1c48dbbb44f7d23ab14c1ece5b0bf1855b1a40a093a409703053be04c4866559  amd-milan-vcek.pem
cc9a52fbed3fbc6e4a0a50149a541a75938f975658909c2a6084767829b36e85  amd-turin-cert-chain.pem
8897d04ed1c2ede8da7ceb72a2ea4acd1452df3df229a8c6039272cf76f9c994  amd-turin-vcek.pem
60c8496086bb6adef5e5f5d95423e54765e832c9a49116e868d8a76031c6e7b3  intel-collateral.json
469df6cce926e5c125bc12d64f02c4ca5467198dbdcdc25ee5b952445545304e  nitro-evervault-beta-debug.b64
870b24f8b2cf78c4cc76287b50825ec59620d2400093aecc856241c4aa5bba4a  nitro-evervault-beta-valid.b64
e895784659add808421dd3ade075f8872eabfbdd2b9d4150224e090f07d04bc0  nitro-evervault-valid.b64
```

## Synthetic evidence

The `synthetic-*` vectors do not come from this directory. `js/e2e/synthetic.ts` builds X.509
chains, SEV-SNP reports and Nitro documents in the real formats and signs them with keys made
during the run and then discarded. No private key is in this repository. Those vectors' hosts
pin the throwaway roots, and their verdicts say `trust_anchors: "custom"`.
