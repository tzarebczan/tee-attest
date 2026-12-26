//! The engine: one request in, one verdict out (UNIVERSAL §6).
//!
//! The order of the checks is fixed and the same for every provider. `quote` is first, and
//! when it fails it is the only check: nothing the evidence says is read as fact before the
//! vendor's signature holds.

use crate::bindings::Expected;
use crate::bindings::dstack::{compose_hash_of, decode_event_log, event_value, replay_rtmr3};
use crate::encoding::short_hex;
use crate::error::VerifyError;
use crate::hardware::{self, Details, HardwareError, HardwareFacts};
use crate::model::{BINDING_CHECKS, Check, CheckName, ENGINE, MeasurementPolicy, Policy, Request, Verdict};
use crate::providers::{self, Bundle, DstackWorkload, ProviderAdapter, ProviderInfo};
use crate::trust::Host;
use crate::workload::{WorkloadClaim, WorkloadManifest, compute_workload_digest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// Nitro's clock and ours may differ by this much before a document counts as from the future.
const CLOCK_SKEW_SECONDS: u64 = 60;

/// Verify a request with the provider adapter its `provider` names.
pub fn verify(request: &Request, host: &Host) -> Verdict {
    match providers::find(&request.provider, host) {
        Ok(adapter) => verify_with_adapter(adapter.as_ref(), request, host),
        Err(error) => Verdict::failed(&request.provider, error),
    }
}

/// Verify a request with an adapter of the caller's own (Rust hosts).
pub fn verify_with_adapter(adapter: &dyn ProviderAdapter, request: &Request, host: &Host) -> Verdict {
    judge(adapter, request, host).unwrap_or_else(|error| Verdict::failed(&request.provider, error))
}

struct Prepared {
    bundle: Bundle,
    expected: Expected,
    /// Set when the binding commits to a workload digest.
    workload: Option<WorkloadClaim>,
}

fn prepare(adapter: &dyn ProviderAdapter, request: &Request) -> Result<Prepared, VerifyError> {
    let manifest = request.policy.validated_workload_digest()?;
    let mut bundle = adapter.bundle(request)?;
    let mut expected = Expected::parse(&request.expect)?;
    bundle.binding.validate(&expected, &bundle.hardware.kind)?;
    let workload = workload_claim(&bundle, request, manifest)?;
    if let Some(claim) = &workload {
        // The hash is checked over the digest the evidence names, so that a guest running another
        // workload is told apart from evidence bound to nobody. `workload` compares it with the pin.
        expected.workload_digest = claim.observed.as_ref().or(claim.pinned.as_ref()).and_then(|digest| hex::decode(digest).ok());
    }
    if bundle.dstack.is_some() && bundle.hardware.kind != "tdx" {
        return Err(VerifyError::unsupported("a dstack workload needs a TDX quote"));
    }
    if request.policy.max_age_seconds.is_some() && bundle.hardware.kind != "nitro" {
        return Err(VerifyError::unsupported(
            "policy.max_age_seconds is for Nitro documents, which carry a timestamp: a TDX quote or an SEV-SNP report has none, and its freshness comes from the nonce",
        ));
    }
    if let Some(collateral) = &request.collateral {
        if bundle.hardware.kind == "tdx" {
            bundle.hardware.collateral = collateral.tdx.clone();
        }
        if bundle.hardware.kind == "sev-snp" {
            for (i, text) in collateral.snp_certs.iter().enumerate() {
                bundle.hardware.certs.extend(crate::encoding::certificates(&format!("collateral.snp_certs[{i}]"), text)?);
            }
        }
    }
    Ok(Prepared { bundle, expected, workload })
}

/// What the request pins and what the evidence names, for a binding that commits to a workload.
/// `manifest`: the digest of `policy.workload_manifest`.
fn workload_claim(bundle: &Bundle, request: &Request, manifest: Option<String>) -> Result<Option<WorkloadClaim>, VerifyError> {
    if !bundle.binding.commits_to_workload() {
        if manifest.is_some() {
            return Err(VerifyError::unsupported(format!(
                "policy.workload_manifest is not checked by the {} binding of this request; remove it or use the workload/v1 binding",
                bundle.binding.name()
            )));
        }
        return Ok(None);
    }
    request.policy.require_pinned_guest(&bundle.hardware.kind)?;
    let pinned = request.expect.workload_digest.clone().or_else(|| manifest.clone());
    Ok(Some(WorkloadClaim { pinned, manifest, observed: bundle.workload_digest.clone() }))
}

fn judge(adapter: &dyn ProviderAdapter, request: &Request, host: &Host) -> Result<Verdict, VerifyError> {
    let Prepared { bundle, expected, workload } = prepare(adapter, request)?;
    let policy = &request.policy;
    let kind = bundle.hardware.kind.clone();
    let verifier = hardware::verifier(&kind).ok_or_else(|| VerifyError::unsupported(format!("no verifier for {kind} evidence")))?;

    let mut verdict = Verdict {
        ok: false,
        result: "attestation_rejected",
        provider: request.provider.clone(),
        hardware: Some(kind.clone()),
        binding: Some(bundle.binding.name()),
        trust_anchors: "production",
        checks: vec![],
        facts: Map::new(),
        measurements: BTreeMap::new(),
        workload_digest: None,
        error: None,
        engine: ENGINE,
    };
    // Said for every verdict about this hardware, a rejection included: which roots judged it.
    let custom_anchors = match kind.as_str() {
        "tdx" => host.intel_root().is_some(),
        "sev-snp" => host.amd_roots().1,
        _ => host.nitro_roots().1,
    };
    if custom_anchors {
        verdict.trust_anchors = "custom";
    }
    let mut facts = match verifier.verify(&bundle.hardware, host) {
        Ok(facts) => facts,
        Err(HardwareError::Rejected(why)) => {
            // The hardware trust anchor failed: this is the only check, and it is never optional.
            verdict.checks =
                vec![Check { name: CheckName::Quote, ok: false, optional: false, detail: format!("{}: {why}", vendor(&kind)) }];
            return Ok(verdict);
        }
        Err(HardwareError::Unavailable { message, needs }) => return Ok(verdict.with_error(VerifyError::unavailable(message, needs))),
        Err(HardwareError::Malformed(why)) => return Ok(verdict.with_error(VerifyError::malformed(why))),
    };
    if facts.custom_anchors {
        verdict.trust_anchors = "custom";
    }

    let mut checks: Vec<Check> = Vec::new();
    let mut add = |name: CheckName, ok: bool, detail: String| {
        checks.push(Check { name, ok, optional: !ok && policy.optional_checks.contains(&name), detail });
    };
    add(CheckName::Quote, true, quote_detail(&facts));
    tcb(&facts, policy, &mut add);
    add(CheckName::NoDebug, !facts.debug, if facts.debug { debug_detail(&facts) } else { "not a debug enclave".into() });
    guest_policy(&facts, policy, &mut add);

    let outcomes = bundle.binding.evaluate(&expected, &facts);
    if !outcomes.iter().any(|(name, _, _)| BINDING_CHECKS.contains(name)) {
        add(CheckName::Nonce, false, "the evidence is bound to nothing the caller expects and could be a replay".into());
    }
    let bound = outcomes.iter().all(|(_, ok, _)| *ok);
    for (name, ok, detail) in outcomes {
        add(name, ok, detail);
    }
    let workload = workload.map(|claim| claim.judge(bound));
    match &workload {
        Some(Ok(digest)) => {
            add(CheckName::Workload, true, format!("the evidence is bound to the pinned workload digest {}", short_hex(digest)))
        }
        Some(Err((_, why))) => add(CheckName::Workload, false, why.clone()),
        None => {}
    }
    freshness(&facts, policy, host, &mut add);

    let mut measurements = facts.measurements.clone();
    if let Some(workload) = &bundle.dstack {
        dstack(workload, &facts, &mut measurements, &mut add);
    }
    if let Some(present) = bundle.gpu {
        let detail = if present {
            "GPU evidence is present, and this offline engine cannot ask NVIDIA's service about it: judge it with an Attestor that can (SPEC §4)"
        } else {
            "no GPU evidence in the report"
        };
        add(CheckName::Gpu, false, detail.into());
    }
    let (ok, detail) = judge_measurements(policy, &measurements);
    add(CheckName::Measurements, ok, detail);

    if bundle.tpm.is_some() || policy.tpm.is_active() {
        match &bundle.tpm {
            None => add(CheckName::Tpm, false, "policy.tpm requires a TPM 2.0 quote bound to the hardware report, but none was provided".into()),
            Some(tpm_ev) => match crate::hardware::tpm2::verify_tpm2_quote(tpm_ev, &bundle.hardware.body, host.now, &policy.tpm) {
                Ok(verified) => {
                    let pcrs_json: Map<String, Value> = verified.pcrs.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
                    facts.facts.insert(
                        "tpm".into(),
                        json!({
                            "verified": true,
                            "trust_anchor": verified.trust_anchor,
                            "ak_subject_cn": verified.ak_subject_cn,
                            "ak_spki_sha256": verified.ak_spki_sha256,
                            "event_log_verified": verified.event_log_verified,
                            "event_count": verified.event_count,
                            "pcr4_boot_digests": verified.pcr4_boot_digests,
                            "pcrs": pcrs_json,
                        }),
                    );
                    if verified.trust_anchor != "gcp-shielded-vm" {
                        verdict.trust_anchors = "custom";
                    }
                    let ev_note = if verified.event_log_verified {
                        format!(", {} TCG2 events replayed", verified.event_count)
                    } else {
                        String::new()
                    };
                    add(
                        CheckName::Tpm,
                        true,
                        format!("TPM 2.0 quote verified against {} (bound to SHA-256 of report{ev_note})", verified.trust_anchor),
                    );
                }
                Err(why) => add(CheckName::Tpm, false, why),
            },
        }
    }

    let failed: Vec<CheckName> = checks.iter().filter(|c| !c.ok && !c.optional).map(|c| c.name).collect();
    verdict.ok = failed.is_empty();
    // SPEC §6: rejected only for the software, decided from the check names.
    verdict.result = if failed.is_empty() {
        "ok"
    } else if failed.iter().all(|name| *name == CheckName::Measurements) {
        "measurements_changed"
    } else if let Some(Err((result, _))) = &workload
        && failed == [CheckName::Workload]
    {
        result
    } else {
        "attestation_rejected"
    };
    verdict.workload_digest = workload.and_then(Result::ok).filter(|_| verdict.ok);
    verdict.checks = checks;
    verdict.facts = facts.facts;
    verdict.measurements = measurements;
    Ok(verdict)
}

fn vendor(kind: &str) -> &'static str {
    match kind {
        "tdx" => "Intel's check of the quote failed",
        "sev-snp" => "AMD's signature chain on the report failed",
        "nitro" => "AWS's signature chain on the document failed",
        _ => "the hardware vendor's check failed",
    }
}

fn quote_detail(facts: &HardwareFacts) -> String {
    let roots = if facts.custom_anchors { " (roots set by the host, not the vendor's)" } else { "" };
    match &facts.details {
        Details::Tdx { .. } => format!("Intel DCAP signature chain verified{roots}"),
        Details::Snp { product, signer, .. } => {
            format!(
                "AMD signature chain verified: report signed by the {} of a {product} processor, up to the pinned root{roots}",
                signer.to_uppercase()
            )
        }
        Details::Nitro { .. } => format!("AWS Nitro signature chain verified up to the pinned root{roots}"),
    }
}

fn debug_detail(facts: &HardwareFacts) -> String {
    match &facts.details {
        Details::Tdx { .. } => "a DEBUG TD: its host can read its memory".into(),
        Details::Snp { .. } => "the guest policy allows debugging: its host can read its memory".into(),
        Details::Nitro { .. } => "a debug-mode enclave (PCR0 is zero): its parent instance can read its console and memory".into(),
    }
}

fn tcb(facts: &HardwareFacts, policy: &Policy, add: &mut impl FnMut(CheckName, bool, String)) {
    match &facts.details {
        Details::Tdx { tcb_status, advisory_ids, tcb_evaluation_data_number, .. } => {
            let advisories = if advisory_ids.is_empty() { String::new() } else { format!(", advisories {}", advisory_ids.join(",")) };
            let evaluation = tcb_evaluation_data_number.map(|n| n.to_string()).unwrap_or_else(|| "unknown".into());
            // A floor that cannot be compared fails: the collateral's age is then unknown.
            let (recent, floor) = match policy.tdx.min_tcb_evaluation_data_number {
                None => (true, String::new()),
                Some(min) => (tcb_evaluation_data_number.is_some_and(|n| n >= min), format!(" (the policy asks for at least {min})")),
            };
            add(
                CheckName::Tcb,
                recent && policy.allowed_tcb_statuses.contains(tcb_status),
                format!("TCB status {tcb_status}{advisories}, judged with Intel's TCB evaluation {evaluation}{floor}"),
            );
        }
        Details::Snp { reported_tcb, product, .. } => {
            let fmc = reported_tcb.fmc.map(|v| format!("fmc {v}, ")).unwrap_or_default();
            let shown = format!(
                "{fmc}bootloader {}, tee {}, snp {}, microcode {}",
                reported_tcb.bootloader, reported_tcb.tee, reported_tcb.snp, reported_tcb.microcode
            );
            match &policy.snp.min_tcb {
                None => {
                    add(CheckName::Tcb, true, format!("reported TCB {shown}; the policy sets no minimum (AMD publishes no TCB status)"))
                }
                Some(min) if min.fmc.is_some() && reported_tcb.fmc.is_none() => add(
                    CheckName::Tcb,
                    false,
                    format!(
                        "the policy sets a minimum fmc and a {product} processor reports none: a minimum TCB is for one product (reported TCB {shown})"
                    ),
                ),
                Some(min) => {
                    let ok = reported_tcb.bootloader >= min.bootloader
                        && reported_tcb.tee >= min.tee
                        && reported_tcb.snp >= min.snp
                        && reported_tcb.microcode >= min.microcode
                        && min.fmc.is_none_or(|want| reported_tcb.fmc.is_some_and(|have| have >= want));
                    add(CheckName::Tcb, ok, format!("reported TCB {shown} against the policy's minimum"));
                }
            }
        }
        Details::Nitro { .. } => {}
    }
}

fn guest_policy(facts: &HardwareFacts, policy: &Policy, add: &mut impl FnMut(CheckName, bool, String)) {
    let Details::Snp { policy: bits, vmpl, guest_svn, product, signer, .. } = &facts.details else { return };
    let snp = &policy.snp;
    let mut problems: Vec<String> = Vec::new();
    if bits & hardware::snp::POLICY_MIGRATE_MA != 0 && !snp.allow_migration_agent {
        problems.push("the guest may be moved by a migration agent".into());
    }
    if snp.require_single_socket && bits & hardware::snp::POLICY_SINGLE_SOCKET == 0 {
        problems.push("the guest is not held to a single socket".into());
    }
    if *guest_svn < snp.min_guest_svn {
        problems.push(format!("guest SVN {guest_svn} is below {}", snp.min_guest_svn));
    }
    if let Some(max) = snp.max_vmpl
        && *vmpl > max
    {
        problems.push(format!("the report was asked from VMPL {vmpl}, above {max}"));
    }
    if let Some(products) = &snp.allowed_products
        && !products.contains(product)
    {
        problems.push(format!("a {product} processor is not accepted"));
    }
    if let Some(signers) = &snp.allowed_signers
        && !signers.iter().any(|s| s == signer)
    {
        problems.push(format!("a report signed by a {} is not accepted", signer.to_uppercase()));
    }
    let detail =
        if problems.is_empty() { format!("guest policy {bits:#x}, VMPL {vmpl}, guest SVN {guest_svn}") } else { problems.join("; ") };
    add(CheckName::GuestPolicy, problems.is_empty(), detail);
}

fn freshness(facts: &HardwareFacts, policy: &Policy, host: &Host, add: &mut impl FnMut(CheckName, bool, String)) {
    let (Details::Nitro { timestamp_ms, .. }, Some(max_age)) = (&facts.details, policy.max_age_seconds) else { return };
    let made = timestamp_ms / 1000;
    if made > host.now + CLOCK_SKEW_SECONDS {
        add(CheckName::Freshness, false, format!("the document is dated {}s in the future", made - host.now));
    } else {
        let age = host.now.saturating_sub(made);
        add(CheckName::Freshness, age <= max_age, format!("the document is {age}s old (at most {max_age}s accepted)"));
    }
}

/// SPEC §5.8 and §5.9. Only measured values fill the measurements: the provider's own claims
/// are shown in a detail, never used.
fn dstack(
    workload: &DstackWorkload,
    facts: &HardwareFacts,
    measurements: &mut BTreeMap<String, String>,
    add: &mut impl FnMut(CheckName, bool, String),
) {
    let Details::Tdx { mr_config_id, rtmr3, .. } = &facts.details else { return };
    let mr_config_id = hex::encode(mr_config_id);
    let (mut compose_hash, mut os_image_hash, mut app_id) = (String::new(), String::new(), String::new());
    match decode_event_log(workload.event_log.as_ref()).and_then(|events| Ok((replay_rtmr3(&events)?, events))) {
        Ok((replayed, events)) => {
            let rtmr_ok = replayed == hex::encode(rtmr3);
            add(CheckName::Rtmr3, rtmr_ok, "event log replays to the quote's RTMR3".into());
            let logged = event_value(&events, "compose-hash").map(str::to_string);
            let computed = workload.app_compose.as_deref().map(compose_hash_of);
            let compose_ok = match &computed {
                Some(c) => Some(c) == logged.as_ref() && mr_config_id == format!("01{c:0<94}"),
                None => false,
            };
            if rtmr_ok {
                os_image_hash = event_value(&events, "os-image-hash").unwrap_or_default().to_string();
                app_id = event_value(&events, "app-id").unwrap_or_default().to_string();
            }
            let shown = computed.as_deref().map(short_hex).unwrap_or_else(|| "missing".into());
            let claimed = match &workload.claimed_compose_hash {
                Some(c) if !compose_ok => format!("; the report claims {}", short_hex(c)),
                _ => String::new(),
            };
            if rtmr_ok && compose_ok {
                compose_hash = computed.unwrap_or_default();
            }
            add(CheckName::Compose, compose_ok, format!("app compose hash {shown} bound in MRCONFIGID and RTMR3{claimed}"));
        }
        Err(message) => {
            add(CheckName::Rtmr3, false, format!("event log check failed: {message}"));
            add(CheckName::Compose, false, "no replayable event log, so the compose hash is unbound".into());
        }
    }
    measurements.insert("compose_hash".into(), compose_hash);
    measurements.insert("os_image_hash".into(), os_image_hash);
    measurements.insert("app_id".into(), app_id);
}

fn judge_measurements(policy: &Policy, measured: &BTreeMap<String, String>) -> (bool, String) {
    match &policy.measurements {
        None => (
            false,
            "the request has no measurement policy: give policy.measurements = {\"allow\": [...]} to accept specific software, or \"any\" to accept any software on genuine hardware".into(),
        ),
        Some(MeasurementPolicy::Any) => (true, "the policy accepts any software: the measurements are reported, not judged".into()),
        Some(MeasurementPolicy::Allow(rules)) => {
            let matches = |rule: &BTreeMap<String, String>| {
                rule.iter().all(|(name, wanted)| {
                    let wanted = wanted.strip_prefix("0x").unwrap_or(wanted).to_ascii_lowercase();
                    // A rule field never matches an unmeasured (empty or absent) value.
                    measured.get(name).is_some_and(|have| !have.is_empty() && *have == wanted)
                })
            };
            match rules.iter().position(matches) {
                Some(index) => (true, format!("the measurements match allow rule {index}")),
                None => (false, format!("the measurements match none of the {} allow rule(s)", rules.len())),
            }
        }
    }
}

/// What a request's evidence says before anything is verified, and what a verification still
/// needs. Never a basis for trust.
#[derive(Debug, Clone, Serialize)]
pub struct InspectionReport {
    pub provider: String,
    pub hardware: String,
    pub binding: &'static str,
    /// Always false: nothing here is verified.
    pub verified: bool,
    pub summary: Map<String, Value>,
    /// Collateral to fetch before `verify` can judge (empty when everything is there).
    pub needs: Vec<Value>,
}

pub fn inspect(request: &Request, host: &Host) -> Result<InspectionReport, VerifyError> {
    let adapter = providers::find(&request.provider, host)?;
    let Prepared { bundle, .. } = prepare(adapter.as_ref(), request)?;
    let kind = bundle.hardware.kind.clone();
    let verifier = hardware::verifier(&kind).ok_or_else(|| VerifyError::unsupported(format!("no verifier for {kind} evidence")))?;
    let inspection = verifier.inspect(&bundle.hardware).map_err(|e| match e {
        HardwareError::Malformed(why) | HardwareError::Rejected(why) => VerifyError::malformed(why),
        HardwareError::Unavailable { message, needs } => VerifyError::unavailable(message, needs),
    })?;
    Ok(InspectionReport {
        provider: request.provider.clone(),
        hardware: kind,
        binding: bundle.binding.name(),
        verified: false,
        summary: inspection.summary,
        needs: inspection.needs,
    })
}

pub fn providers(host: &Host) -> Result<Vec<ProviderInfo>, VerifyError> {
    providers::list(host)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    request: Request,
    host: Host,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostOnly {
    #[serde(default)]
    host: Option<Host>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadDigestCall {
    manifest: WorkloadManifest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExporterCall {
    /// `sha256` or `sha384`: the cipher suite's hash.
    hash: String,
    exporter_master_secret: String,
    label: String,
    #[serde(default)]
    context: String,
    length: usize,
}

fn error_json(error: &VerifyError) -> String {
    json!({ "error": error }).to_string()
}

/// `call_json` for a caller that holds bytes (the WebAssembly interface). Bytes that are not
/// UTF-8 are answered like a call that does not parse: for `verify`, a verdict that is not ok.
pub fn call_bytes(op: &[u8], input: &[u8]) -> String {
    match (std::str::from_utf8(op), std::str::from_utf8(input)) {
        (Ok(op), Ok(input)) => call_json(op, input),
        (Ok("verify"), Err(_)) => serde_json::to_string(&Verdict::failed("", VerifyError::unsupported("the call is not UTF-8")))
            .unwrap_or_else(|_| error_json(&VerifyError::unsupported("the call is not UTF-8"))),
        _ => error_json(&VerifyError::unsupported("the call is not UTF-8")),
    }
}

/// The JSON interface every surface shares (UNIVERSAL §10): `op` is `verify`, `inspect`,
/// `providers`, `tls13_exporter`, `workload_digest` or `version`. Never panics on its input; a request that does
/// not parse is an `unsupported_request` error.
pub fn call_json(op: &str, input: &str) -> String {
    match op {
        "verify" => match serde_json::from_str::<Call>(input) {
            Ok(call) => serde_json::to_string(&verify(&call.request, &call.host)),
            Err(e) => serde_json::to_string(&Verdict::failed("", VerifyError::unsupported(format!("the call does not parse: {e}")))),
        }
        .unwrap_or_else(|e| error_json(&VerifyError::unsupported(format!("the verdict does not serialise: {e}")))),
        "inspect" => match serde_json::from_str::<Call>(input) {
            Ok(call) => match inspect(&call.request, &call.host) {
                Ok(report) => serde_json::to_string(&report).unwrap_or_default(),
                Err(error) => error_json(&error),
            },
            Err(e) => error_json(&VerifyError::unsupported(format!("the call does not parse: {e}"))),
        },
        "providers" => match serde_json::from_str::<HostOnly>(if input.is_empty() { "{}" } else { input }) {
            Ok(call) => match providers(&call.host.unwrap_or_default()) {
                Ok(list) => json!({ "providers": list }).to_string(),
                Err(error) => error_json(&error),
            },
            Err(e) => error_json(&VerifyError::unsupported(format!("the call does not parse: {e}"))),
        },
        "tls13_exporter" => {
            let derive = || -> Result<String, String> {
                let call: ExporterCall = serde_json::from_str(input).map_err(|e| format!("the call does not parse: {e}"))?;
                let hash = crate::bindings::exporter::SuiteHash::parse(&call.hash).ok_or("hash must be sha256 or sha384")?;
                let secret = hex::decode(&call.exporter_master_secret).map_err(|_| "exporter_master_secret is not hex")?;
                let context = hex::decode(&call.context).map_err(|_| "context is not hex")?;
                if call.length == 0 || call.length > 255 {
                    return Err("length must be 1 to 255".into());
                }
                crate::bindings::exporter::tls13_exporter(hash, &secret, &call.label, &context, call.length).map(hex::encode)
            };
            match derive() {
                Ok(value) => json!({ "value": value }).to_string(),
                Err(why) => error_json(&VerifyError::unsupported(why)),
            }
        }
        "workload_digest" => match serde_json::from_str::<WorkloadDigestCall>(input) {
            Ok(call) => match compute_workload_digest(&call.manifest) {
                Ok(value) => json!({ "value": value }).to_string(),
                Err(error) => error_json(&error),
            },
            Err(e) => error_json(&VerifyError::unsupported(format!("the call does not parse: {e}"))),
        },
        "version" => json!({
            "engine": ENGINE,
            "hardware": hardware::VERIFIERS.iter().map(|v| v.kind()).collect::<Vec<_>>(),
            "roots": {
                "amd_ark_spki_sha256": crate::trust::AMD_ARK_SPKI_SHA256.iter().map(|(product, pin)| json!({ "product": product, "sha256": pin })).collect::<Vec<_>>(),
                "nitro_root_der_sha256": [crate::trust::AWS_NITRO_ROOT_DER_SHA256],
                "intel": "Intel SGX Root CA, compiled into dcap-qvl",
            },
        })
        .to_string(),
        other => error_json(&VerifyError::unsupported(format!("unknown operation {other:?}"))),
    }
}
