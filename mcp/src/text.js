// What a tool tells the model in words.
//
// Many clients show a model only the text block of a tool result, so the advice has to stand
// there in full: the first words say whether secrets may be sent, and nothing after them can
// be read as a pass when it is not one. The evidence itself is never repeated.

export const VERIFIED = "VERIFIED";
export const NOT_VERIFIED = "NOT VERIFIED — do not send secrets";

export const ERROR_CODES = ["evidence_malformed", "unsupported_request", "verifier_unavailable"];

/**
 * Text that came from the engine, a library, a vendor or the caller, made safe to put on one
 * line of the advice: no control characters, no line break to start a line of its own with,
 * a bounded length. Such text can quote what a hostile endpoint put in its evidence (a field
 * name, say), so the two marks a reader acts on are taken out of it: only this server's own
 * first and last line can say VERIFIED or safe_to_send_secrets.
 */
export function clean(value, max = 400) {
  const text = String(value ?? "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ")
    .replace(/\s+/g, " ")
    .replace(/VERIFIED/g, "verified")
    .replace(/safe_to_send_secrets/gi, "safe-to-send-secrets")
    .trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** What a failed check means, for a reader who does not know the check names. */
const FAILED = {
  quote: "the hardware vendor's signature on the evidence did not verify, so nothing in it can be believed",
  tcb: "the platform's firmware or microcode level is not one the policy accepts",
  "no-debug": "the enclave runs in debug mode, where its memory can be read from outside",
  "guest-policy": "the guest's launch policy is not one the policy accepts",
  nonce: "the evidence does not carry the expected nonce, so it may be a replay",
  "report-data": "the evidence is not bound to the expected report data, so it may be a replay or made for someone else",
  "channel-binding": "the evidence is not bound to the caller's TLS connection, so something may sit between the caller and the enclave",
  "signer-binding": "the key that signs replies is not bound in the evidence",
  "key-binding": "the public key is not the one the evidence commits to",
  "tls-observed": "the TLS key the caller saw is not the one the enclave attested",
  workload: "the workload is not the pinned one, or the evidence is not bound to it",
  freshness: "the evidence is too old or dated in the future",
  rtmr3: "the event log does not match what the hardware measured",
  compose: "the application definition does not match what the hardware measured",
  gpu: "the GPU evidence was not verified",
  measurements: "the software is not software the policy accepts",
};

const HARDWARE = { tdx: "Intel TDX", "sev-snp": "AMD SEV-SNP", nitro: "AWS Nitro" };

const checkLine = (check) => `- ${clean(check.name, 40)}: ${FAILED[check.name] ?? "this check failed"}. Detail: ${clean(check.detail)}`;

/** True only for a verdict that is ok under the vendors' own roots. */
export const safeToSend = (ok, trustAnchors) => ok === true && trustAnchors === "production";

/** What to do about an error result. */
function nextStepFor(verdict, { fetches }) {
  const error = verdict.error ?? {};
  if (verdict.result === "evidence_malformed") {
    return "Pass the evidence exactly as the endpoint returned it (hex, or base64 with a \"base64:\" prefix), under the provider or hardware it really is. list_providers shows each evidence shape. Until a call verifies, do not send secrets.";
  }
  if (verdict.result === "unsupported_request") {
    return "Fix the request as the message says and call again. list_providers shows each provider's evidence shape and bindings. The time, the trust anchors and the registered providers are set by this server's operator and cannot be passed in a call.";
  }
  const failure = error.collateral_error;
  if (Number.isFinite(error.retry_after_seconds)) return `The vendor's certificate service is limiting requests. Call again after ${error.retry_after_seconds} seconds with the same arguments. This is not a rejection and not a pass.`;
  if (failure?.code === "unfetchable") {
    return "This report is signed by a VLEK, a key the cloud provider holds, and AMD does not publish its certificate. Get the VLEK certificate from the cloud provider (it comes with the extended report or the provider's attestation API) and pass it with the evidence (evidence.snp.certs, or certs in verify_quote).";
  }
  if (failure?.code === "not_found") return "The vendor has no certificate for this evidence. Check that the evidence is complete and unchanged; if the endpoint offers certificates with its report, pass them with the evidence.";
  if (failure?.retryable) return "The vendor's certificate service could not be reached. Call again shortly with the same arguments, or pass the collateral yourself (request.collateral). This is not a rejection and not a pass.";
  if (Array.isArray(error.needs) && error.needs.length > 0) {
    return fetches
      ? "The collateral this evidence needs was not complete. Pass all of it yourself (request.collateral; verdict.error.needs lists what and from which vendor address), or leave it out entirely so this server fetches it."
      : "This server does not fetch collateral. Fetch what verdict.error.needs lists from the vendor and pass it as request.collateral.";
  }
  return "Call again shortly. This is not a rejection and not a pass.";
}

/**
 * The advice for one verdict of the universal engine.
 *
 * @param {{ verdict: any, collateral: string, request?: any, fetches?: boolean }} input
 * @returns {{ structured: object, text: string, isError: boolean }}
 */
export function adviseVerdict({ verdict, collateral, request, fetches = true }) {
  const verified = verdict.ok === true;
  const safe = safeToSend(verdict.ok, verdict.trust_anchors);
  const checks = Array.isArray(verdict.checks) ? verdict.checks : [];
  const failed = checks.filter((check) => !check.ok && !check.optional);
  const waived = checks.filter((check) => !check.ok && check.optional);
  const what = [clean(verdict.provider, 60) || "evidence", HARDWARE[verdict.hardware] ?? ""].filter(Boolean).join(", ");
  const lines = [];
  const caveats = [];
  let summary;
  let nextStep;
  const isError = ERROR_CODES.includes(verdict.result);

  if (isError) {
    const why = {
      evidence_malformed: "the evidence could not be read",
      unsupported_request: "the request was refused",
      verifier_unavailable: "the evidence could not be judged yet, which is neither a rejection nor a pass",
    }[verdict.result];
    summary = `${NOT_VERIFIED}. Nothing was verified: ${why} (${verdict.result}). Reason given: ${clean(verdict.error?.message)}`;
    nextStep = nextStepFor(verdict, { fetches });
  } else if (!verified) {
    summary = `${NOT_VERIFIED}. ${what}: ${failed.length} ${failed.length === 1 ? "check" : "checks"} failed (${clean(verdict.result, 40)}).`;
    lines.push("Failed checks:", ...failed.map(checkLine));
    nextStep =
      verdict.result === "measurements_changed"
        ? "The hardware is genuine but runs software the policy does not accept. Do not add the new measurements to the policy yourself: a person who can review that software decides."
        : verdict.result === "workload_digest_missing" || verdict.result === "workload_digest_mismatch"
          ? "Genuine hardware, but not shown to run the pinned workload. Do not replace the expected digest or the manifest with what the endpoint reports: a person who can review that workload decides. If evidence.workload_digest was left out, pass the digest the endpoint answered with."
          : "Treat this endpoint as untrusted. If the evidence may be stale, fetch new evidence with a new nonce of your own and verify again.";
  } else if (!safe) {
    summary = `${NOT_VERIFIED}. ${what}: every check passed, but under custom trust anchors that this server's operator set in place of the hardware vendor's roots. That is a result for tests or a private PKI and proves nothing about a vendor's hardware.`;
    nextStep = "Verify against a server that runs with the vendors' production roots before sending secrets.";
  } else {
    summary = `${VERIFIED}. ${what}, binding ${clean(typeof verdict.binding === "string" ? verdict.binding : "rule", 40)}: every required check passed under the hardware vendor's production roots.`;
    lines.push(`Checks passed: ${checks.filter((check) => check.ok).map((check) => clean(check.name, 40)).join(", ")}.`);
  }

  if (verified) {
    if (request?.policy?.measurements === "any") caveats.push("The policy accepts any software (measurements \"any\"): this shows genuine, non-debug hardware bound to the expected values, not which software runs on it.");
    for (const check of waived) caveats.push(`The ${clean(check.name, 40)} check failed and the policy lists it as optional: ${FAILED[check.name] ?? "it failed"}. Detail: ${clean(check.detail)}`);
    if (verdict.workload_digest !== undefined) caveats.push("The guest itself writes the workload digest into its evidence: it is worth what the pinned measurements cover. If they do not cover the disk the workload is loaded from, whoever controls that disk can claim any digest.");
    caveats.push("The binding is worth what the expected values are worth: a nonce you did not make for this check, or a TLS exporter that is not your own connection's, shows nothing about freshness.");
    if (safe) caveats.push("Send secrets only over the channel or to the key this evidence is bound to.");
  }
  if (caveats.length > 0) lines.push("Keep in mind:", ...caveats.map((caveat) => `- ${caveat}`));
  if (safe) {
    const shown = Object.entries(verdict.measurements ?? {})
      // Digests the engine computed from verified evidence: hex and nothing else, and not the all-zero ones.
      .filter(([name, value]) => /^[a-z0-9_]{1,40}$/.test(name) && typeof value === "string" && /^[0-9a-f]{1,200}$/i.test(value) && /[1-9a-f]/i.test(value))
      .slice(0, 12);
    if (shown.length > 0) lines.push("Measurements:", ...shown.map(([name, value]) => `- ${name}: ${value}`));
  }
  if (safe && /^[0-9a-f]{64}$/.test(verdict.workload_digest ?? "")) lines.push(`Workload digest: ${verdict.workload_digest}`);
  if (collateral === "fetched" || collateral === "cache") lines.push(`Vendor collateral: ${collateral === "fetched" ? "fetched from the vendor during this call" : "from this server's cache"}.`);
  if (nextStep) lines.push(`What to do next: ${nextStep}`);
  lines.push(`safe_to_send_secrets: ${safe}`);

  return {
    structured: { verified, safe_to_send_secrets: safe, summary, verdict, collateral, caveats, ...(nextStep ? { next_step: nextStep } : {}) },
    text: [summary, ...lines].join("\n"),
    isError,
  };
}

/** A verdict for a call the engine never saw, made here and said to be made here. */
export function refusal(code, message, provider = "") {
  return {
    ok: false,
    result: code,
    provider,
    trust_anchors: "production",
    checks: [],
    facts: {},
    measurements: {},
    error: { code, message },
    engine: { name: "tee-attest-mcp", version: "0.1.0" },
  };
}

/** The provider registry, in words. */
export function describeProviders(providers, { customAnchors }) {
  const lines = [`${providers.length} providers. Pass an id as request.provider to verify_enclave; verify_quote uses "custom".`];
  for (const provider of providers) {
    lines.push(
      `- ${clean(provider.id, 60)} (${clean(provider.title, 80)}; ${provider.status}; hardware ${provider.hardware.join(", ")}; bindings ${provider.bindings.join(", ")}, the first is the default${provider.live_check ? "; verify_provider can check it live" : ""})`,
      `  evidence: ${clean(provider.evidence, 300)}`,
      ...provider.gaps.map((gap) => `  not covered: ${clean(gap, 300)}`),
    );
  }
  if (customAnchors) lines.push("This server runs with custom trust anchors for some hardware: verdicts under them say trust_anchors \"custom\" and are never safe_to_send_secrets.");
  return lines.join("\n");
}

/**
 * The advice for a live check of a provider (verify_provider).
 *
 * @param {{ structured: any }} input `structured` without summary; this adds it.
 */
export function adviseLive(result) {
  const { verified, safe_to_send_secrets: safe, provider, model, result: code, enclaves, failures, caveats, error, next_step: nextStep } = result;
  const lines = [];
  let summary;
  const where = `${clean(provider, 60)}${model ? `, model ${clean(model, 120)}` : ""}`;
  if (error) {
    summary = `${NOT_VERIFIED}. Nothing was verified (${clean(code, 40)}). Reason given: ${clean(error.message)}`;
  } else if (!verified) {
    summary = `${NOT_VERIFIED}. ${where}: the live attestation was rejected (${clean(code, 40)}).`;
    lines.push("What failed:", ...failures.map((failure) => `- ${clean(failure)}`));
  } else if (!safe) {
    summary = `${NOT_VERIFIED}. ${where}: the checks passed, but not under the hardware vendor's production roots.`;
  } else {
    const passed = enclaves.filter((enclave) => enclave.ok);
    summary = `${VERIFIED}. ${where}: ${passed.length} ${passed.length === 1 ? "enclave" : "enclaves"} answered a fresh nonce made by this server with genuine Intel TDX evidence, and every required check passed.`;
    for (const enclave of passed) {
      lines.push(`- ${enclave.role} enclave ${clean(enclave.signing_address, 80)}: TCB ${clean(enclave.tcb_status, 40)}, compose ${clean(enclave.measurements.compose_hash, 80)}, OS image ${clean(enclave.measurements.os_image_hash, 80)}`);
    }
  }
  if (verified && caveats.length > 0) lines.push("Keep in mind:", ...caveats.map((caveat) => `- ${caveat}`));
  if (nextStep) lines.push(`What to do next: ${nextStep}`);
  lines.push(`safe_to_send_secrets: ${safe}`);
  return { structured: { ...result, summary }, text: [summary, ...lines].join("\n"), isError: Boolean(error) };
}
