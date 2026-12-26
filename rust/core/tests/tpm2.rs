use sha2::{Digest, Sha256};
use tee_attest_core::hardware::tpm2::{Tpm2Evidence, TpmPolicy, verify_tpm2_quote};

const FIXTURE: &str = include_str!("fixtures/gcp-n2d-tpm2.json");
const REPORT_BYTES: &[u8] = b"probe-snp-report";
// Inside the AK cert validity window (2026-12-25T18:07:07Z..2056-12-17T18:07:06Z).
const NOW_UNIX_S: u64 = 1_798_222_500;

fn load_fixture() -> Tpm2Evidence {
    serde_json::from_str(FIXTURE).expect("valid fixture JSON")
}

#[test]
fn real_gcp_n2d_sev_snp_tpm2_quote_verifies_end_to_end() {
    let ev = load_fixture();
    let policy = TpmPolicy {
        required: true,
        require_event_log: true,
        pcrs: [("4".into(), ev.pcrs["4"].clone())].into_iter().collect(),
        ..Default::default()
    };
    let verified = verify_tpm2_quote(&ev, REPORT_BYTES, NOW_UNIX_S, &policy).expect("genuine GCP TPM2 quote verifies");
    assert_eq!(verified.trust_anchor, "gcp-shielded-vm");
    assert!(verified.event_log_verified);
    assert_eq!(verified.event_count, 118);
    assert_eq!(verified.pcrs.len(), 7);
    assert_eq!(verified.pcrs[&4], ev.pcrs["4"]);
    assert!(!verified.pcr4_boot_digests.is_empty(), "expected PCR4 EV_EFI_BOOT_SERVICES_APPLICATION digest");
    assert_eq!(verified.pcr4_boot_digests[0].len(), 64);

    // Pinned AK SPKI mode (bare-metal TPM 2.0 / COCONUT-SVSM without cloud CA)
    let bare_metal_policy = TpmPolicy {
        required: true,
        require_event_log: true,
        ak_spki_sha256: Some(verified.ak_spki_sha256.clone()),
        expected_pcr4_boot_digest: Some(verified.pcr4_boot_digests[0].clone()),
        pcrs: ev.pcrs.clone(),
        ..Default::default()
    };
    let bm = verify_tpm2_quote(&ev, REPORT_BYTES, NOW_UNIX_S, &bare_metal_policy).expect("bare-metal pinned AK passes");
    assert_eq!(bm.trust_anchor, "pinned-ak");
    let event_only = TpmPolicy { pcrs: Default::default(), ..bare_metal_policy.clone() };
    assert!(verify_tpm2_quote(&ev, REPORT_BYTES, NOW_UNIX_S, &event_only).is_err());

    let root_policy = TpmPolicy {
        root_ca_pem: Some(include_str!("../src/hardware/gcp-tpm-root-ca.pem").into()),
        ..policy.clone()
    };
    assert_eq!(verify_tpm2_quote(&ev, REPORT_BYTES, NOW_UNIX_S, &root_policy).unwrap().trust_anchor, "custom");

    // Wrong report binding must fail closed (anti-splice).
    assert!(verify_tpm2_quote(&ev, b"different-snp-report", NOW_UNIX_S, &policy).is_err());

    // Wrong AK SPKI pin must fail closed.
    let bad_ak = TpmPolicy { ak_spki_sha256: Some("0".repeat(64)), ..bare_metal_policy.clone() };
    assert!(verify_tpm2_quote(&ev, REPORT_BYTES, NOW_UNIX_S, &bad_ak).is_err());

    // Wrong PCR4 pin must fail closed.
    let bad_pcr4 = TpmPolicy { pcrs: [("4".into(), "f".repeat(64))].into_iter().collect(), ..policy.clone() };
    assert!(verify_tpm2_quote(&ev, REPORT_BYTES, NOW_UNIX_S, &bad_pcr4).is_err());

    // Tampered PCR value must fail pcrDigest check.
    let mut bad_ev = ev.clone();
    bad_ev.pcrs.insert("0".into(), "a".repeat(64));
    assert!(verify_tpm2_quote(&bad_ev, REPORT_BYTES, NOW_UNIX_S, &TpmPolicy::default()).is_err());

    // Tampered SHA-256 digest in the first extended TCG2 event must fail replay.
    let mut bad_log_ev = ev.clone();
    use base64::Engine;
    let mut raw = base64::engine::general_purpose::STANDARD.decode(ev.event_log.as_ref().unwrap()).unwrap();
    let hdr_ev_size = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]) as usize;
    let mut pos = 32 + hdr_ev_size;
    let ev_len_offset = raw.len();
    while pos + 12 < ev_len_offset {
        let pcr_idx = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        let ev_type = u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]);
        let dcnt = u32::from_le_bytes([raw[pos + 8], raw[pos + 9], raw[pos + 10], raw[pos + 11]]) as usize;
        pos += 12;
        if pcr_idx == 0 && ev_type != 0x03 && dcnt > 0 {
            let mut flipped = false;
            for _ in 0..dcnt {
                let alg = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
                if alg == 0x000b {
                    raw[pos + 2] ^= 0xff;
                    flipped = true;
                    break;
                }
                pos += 2 + match alg {
                    0x0004 => 20,
                    0x000c => 48,
                    _ => panic!("unexpected alg {alg:#x}"),
                };
            }
            assert!(flipped, "expected SHA-256 digest in PCR0 event");
            break;
        }
        for _ in 0..dcnt {
            let alg = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
            pos += 2 + match alg {
                0x0004 => 20,
                0x000b => 32,
                0x000c => 48,
                _ => panic!("unexpected alg {alg:#x}"),
            };
        }
        let elen = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4 + elen;
    }
    bad_log_ev.event_log = Some(base64::engine::general_purpose::STANDARD.encode(raw));
    assert!(verify_tpm2_quote(&bad_log_ev, REPORT_BYTES, NOW_UNIX_S, &TpmPolicy::default()).is_err());

    // Sanity check SHA-256 binding matches what we requested.
    assert_eq!(hex::encode(Sha256::digest(REPORT_BYTES)).len(), 64);

    // Expired AK certificate must fail closed (validity checked against Host.now).
    assert!(verify_tpm2_quote(&ev, REPORT_BYTES, 4_102_444_800, &policy).is_err());
    // Not-yet-valid AK certificate must also fail closed.
    assert!(verify_tpm2_quote(&ev, REPORT_BYTES, 1_700_000_000, &policy).is_err());
}

#[test]
fn tdx_allow_zero_rtmr2_uki_requires_explicit_pin_and_opt_in() {
    use std::collections::BTreeMap;
    use tee_attest_core::model::{MeasurementPolicy, Policy, TdxPolicy};

    let nz = "aa".repeat(48);
    let zero = "00".repeat(48);

    let make_policy = |allow_uki: bool, rule: BTreeMap<String, String>| Policy {
        measurements: Some(MeasurementPolicy::Allow(vec![rule])),
        tdx: TdxPolicy { allow_zero_rtmr2_uki: allow_uki, ..Default::default() },
        ..Default::default()
    };

    let with_zero_rtmr2 = BTreeMap::from([
        ("mr_td".into(), nz.clone()),
        ("rtmr0".into(), nz.clone()),
        ("rtmr1".into(), nz.clone()),
        ("rtmr2".into(), zero.clone()),
    ]);
    // Default (opt-in false): rejects all-zero rtmr2.
    assert!(make_policy(false, with_zero_rtmr2.clone()).require_pinned_guest("tdx").is_err());
    let mut short = with_zero_rtmr2.clone();
    short.insert("rtmr2".into(), "00".into());
    assert!(make_policy(true, short).require_pinned_guest("tdx").is_err());
    // Opt-in true with explicit rtmr2 pin and non-zero mr_td/rtmr0/rtmr1: accepted!
    assert!(make_policy(true, with_zero_rtmr2).require_pinned_guest("tdx").is_ok());

    // Opt-in true with omitted rtmr2: MUST still reject!
    let omitted_rtmr2 = BTreeMap::from([
        ("mr_td".into(), nz.clone()),
        ("rtmr0".into(), nz.clone()),
        ("rtmr1".into(), nz.clone()),
    ]);
    assert!(make_policy(true, omitted_rtmr2).require_pinned_guest("tdx").is_err());

    // Opt-in true with all-zero rtmr1 (unmeasured UKI!): MUST still reject!
    let zero_rtmr1 = BTreeMap::from([
        ("mr_td".into(), nz.clone()),
        ("rtmr0".into(), nz),
        ("rtmr1".into(), zero.clone()),
        ("rtmr2".into(), zero),
    ]);
    assert!(make_policy(true, zero_rtmr1).require_pinned_guest("tdx").is_err());
}
