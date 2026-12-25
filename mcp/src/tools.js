// The five tools: what each takes, what each answers, and what each tells a model.
//
// The descriptions are read by models that will act on the answer, so each says what a pass
// shows and what it does not. Nothing here takes the time, a trust anchor or a provider
// registration from a call: every input schema is closed, and the engine's own request
// schema is closed too.

import { assertCheckable, violation } from "./schema.js";
import { adviseLive, adviseVerdict, clean, describeProviders, ERROR_CODES, refusal, safeToSend } from "./text.js";

const text = (description) => ({ type: "string", description });

const WORKLOAD_DIGEST = "The digest of the workload that must run, 64 lowercase hex characters, from a source you trust (a release, a reviewed manifest). Never the one the endpoint reports.";

const EXPECT = {
  type: "object",
  description:
    "What the evidence must be bound to. Every value given must be one the binding reads, or the call is refused. Use values you chose or observed yourself: a nonce you made for this check, the exporter of your own TLS connection. A value the other side handed you shows nothing about freshness.",
  properties: {
    nonce: text("Your own fresh random nonce, hex, 16 to 512 bytes, that you sent to the endpoint before it made the evidence."),
    report_data: text("TDX and SEV-SNP with the \"raw\" binding: the exact report data you expect, hex, up to 64 bytes (zero padded on the right)."),
    user_data: text("Nitro: the exact user_data you expect, hex."),
    public_key: text("A public key the evidence must commit to, hex."),
    tls_exporter: text("The RFC 9266 exporter (\"EXPORTER-Channel-Binding\", 32 bytes, hex) of your own TLS 1.3 connection to the endpoint, for the \"channel/v1\" and \"workload/v1\" bindings."),
    tls_spki_sha256: text("near gateways: SHA-256 (hex) of the TLS public key you observed on your connection."),
    workload_digest: text(`${WORKLOAD_DIGEST} Read by the "workload/v1" binding.`),
  },
};

const WORKLOAD_MANIFEST = {
  type: "object",
  description:
    "The content-addressed layers the workload must be made of (workload/v1). Its digest must be the expected workload digest, or is the expected one when none is given. Take it from a source you trust, not from the endpoint.",
  properties: {
    schema: { type: "string", enum: ["workload/v1"] },
    baseDigest: text("SHA-256 of the base, 64 lowercase hex characters."),
    layers: {
      type: "array",
      minItems: 1,
      description: "Lowest first: the order is part of the digest.",
      items: {
        type: "object",
        properties: { name: { type: "string" }, sha256: { type: "string" }, bytes: { type: "integer" } },
        required: ["name", "sha256"],
        additionalProperties: false,
      },
    },
    profileDigest: text("Optional: SHA-256 of a profile laid over the layers."),
  },
  required: ["schema", "baseDigest", "layers"],
  additionalProperties: false,
};

const POLICY = {
  type: "object",
  description:
    "What is acceptable. measurements has no default: without it the measurements check fails. {\"allow\": [{name: hex, …}]} accepts only software you name; \"any\" accepts any software and so shows genuine hardware, not which software runs on it.",
  properties: {
    measurements: {
      anyOf: [{ type: "string", enum: ["any"] }, { type: "object" }],
      description: "\"any\", or {\"allow\": [rule, …]} where a rule maps measurement names (TDX: mr_td, rtmr0…; SEV-SNP: measurement, host_data…; Nitro: pcr0…; dstack: compose_hash, os_image_hash) to hex values that must all match.",
    },
    allowed_tcb_statuses: { type: "array", items: { type: "string" }, description: "TDX: accepted Intel TCB statuses. Default [\"UpToDate\"]." },
    optional_checks: { type: "array", items: { type: "string" }, description: "Checks that may fail without rejecting: only tcb, rtmr3, compose, gpu." },
    require_gpu: { type: "boolean" },
    max_age_seconds: { type: "integer", description: "Nitro: the document may be at most this old." },
    snp: { type: "object", description: "SEV-SNP: min_tcb, allow_migration_agent, require_single_socket, min_guest_svn, max_vmpl, allowed_products, allowed_signers." },
    workload_manifest: WORKLOAD_MANIFEST,
  },
};

const BINDING = {
  anyOf: [{ type: "string" }, { type: "object" }],
  description: "How the evidence is tied to expect: \"raw\", \"fields\", \"channel/v1\", \"workload/v1\", or a rule {\"hash\": \"sha256\"|\"sha384\"|\"sha512\"|\"none\", \"parts\": [{\"utf8\"}|{\"hex\"}|{\"expect\": \"nonce\"|\"tls_exporter\"|\"public_key\"|\"workload_digest\"}]}. Left out: the provider's default.",
};

const CHECK = {
  type: "object",
  properties: { name: { type: "string" }, ok: { type: "boolean" }, optional: { type: "boolean" }, detail: { type: "string" } },
  required: ["name", "ok", "optional", "detail"],
};

const RESULTS = ["ok", "attestation_rejected", "measurements_changed", "workload_digest_missing", "workload_digest_mismatch", ...ERROR_CODES];

const VERDICT = {
  type: "object",
  description: "The engine's verdict (spec/UNIVERSAL.md §3).",
  properties: {
    ok: { type: "boolean" },
    result: { type: "string", enum: RESULTS },
    provider: { type: "string" },
    hardware: { type: "string", enum: ["tdx", "sev-snp", "nitro"] },
    binding: { type: "string" },
    trust_anchors: { type: "string", enum: ["production", "custom"] },
    checks: { type: "array", items: CHECK },
    facts: { type: "object" },
    measurements: { type: "object", additionalProperties: { type: "string" } },
    workload_digest: { type: "string", description: "The workload digest the evidence is bound to and the caller pinned. Only when ok." },
    error: {
      type: "object",
      properties: {
        code: { type: "string", enum: ERROR_CODES },
        message: { type: "string" },
        needs: { type: "array", items: { type: "object" } },
        collateral_error: { type: "object" },
        retry_after_seconds: { type: "integer" },
      },
      required: ["code", "message"],
    },
    engine: { type: "object", properties: { name: { type: "string" }, version: { type: "string" } }, required: ["name", "version"] },
  },
  required: ["ok", "result", "provider", "trust_anchors", "checks", "facts", "measurements", "engine"],
};

const ADVICE = {
  verified: { type: "boolean", description: "True when every required check passed. Not the field to act on: under custom trust anchors this is true and safe_to_send_secrets is false." },
  safe_to_send_secrets: { type: "boolean", description: "Act on this. True only when every required check passed under the hardware vendor's production roots." },
  summary: { type: "string", description: "One sentence that starts with VERIFIED or NOT VERIFIED — do not send secrets." },
};

const VERDICT_OUTPUT = {
  type: "object",
  properties: {
    ...ADVICE,
    verdict: VERDICT,
    collateral: { type: "string", enum: ["request", "fetched", "cache", "none"], description: "Where the vendor collateral the verdict rests on came from." },
    caveats: { type: "array", items: { type: "string" } },
    next_step: { type: "string" },
  },
  required: ["verified", "safe_to_send_secrets", "summary", "verdict", "collateral", "caveats"],
};

const PROVIDER = {
  type: "object",
  properties: {
    id: { type: "string" },
    title: { type: "string" },
    status: { type: "string", enum: ["supported", "preview"] },
    hardware: { type: "array", items: { type: "string" } },
    evidence: { type: "string" },
    bindings: { type: "array", items: { type: "string" } },
    gaps: { type: "array", items: { type: "string" } },
    builtin: { type: "boolean" },
    live_check: { type: "boolean", description: "Whether verify_provider can fetch and check this provider's evidence itself." },
  },
  required: ["id", "title", "status", "hardware", "evidence", "bindings", "gaps", "builtin", "live_check"],
};

const ENCLAVE = {
  type: "object",
  properties: {
    role: { type: "string", enum: ["gateway", "model"] },
    ok: { type: "boolean" },
    signing_address: { type: "string" },
    tcb_status: { type: "string" },
    measurements: {
      type: "object",
      properties: { mr_td: { type: "string" }, compose_hash: { type: "string" }, os_image_hash: { type: "string" }, app_id: { type: "string" } },
      required: ["mr_td", "compose_hash", "os_image_hash", "app_id"],
    },
    checks: { type: "array", items: CHECK },
  },
  required: ["role", "ok", "signing_address", "tcb_status", "measurements", "checks"],
};

const LIVE_OUTPUT = {
  type: "object",
  properties: {
    ...ADVICE,
    provider: { type: "string" },
    model: { type: "string" },
    result: { type: "string", description: "ok, attestation_rejected, measurements_changed, or the code of what went wrong." },
    trust_anchors: { type: "string", enum: ["production", "custom"] },
    enclaves: { type: "array", items: ENCLAVE },
    failures: { type: "array", items: { type: "string" } },
    nonce: { type: "string", description: "The fresh nonce this server made for the check." },
    verified_at: { type: "string" },
    caveats: { type: "array", items: { type: "string" } },
    error: { type: "object", properties: { code: { type: "string" }, message: { type: "string" }, retryable: { type: "boolean" } }, required: ["code", "message", "retryable"] },
    next_step: { type: "string" },
  },
  required: ["verified", "safe_to_send_secrets", "summary", "provider", "model", "result", "trust_anchors", "enclaves", "failures", "caveats"],
};

/** The providers verify_provider can check live, and where the operator puts each key. */
export const LIVE_PROVIDERS = { near: "NEAR_API_KEY", venice: "VENICE_API_KEY" };

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true };

const DEFINITIONS = [
  {
    name: "list_providers",
    title: "List attestation providers",
    description:
      "List the providers whose evidence this server can verify: for each, the hardware (Intel TDX, AMD SEV-SNP, AWS Nitro), the evidence shape verify_enclave takes, the bindings it offers, and what is known not to be covered. Verifies nothing. Call it first when you do not know how an endpoint's evidence is shaped.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    outputSchema: {
      type: "object",
      properties: { providers: { type: "array", items: PROVIDER }, custom_trust_anchors: { type: "boolean", description: "True when this server's operator replaced a vendor root: verdicts under it are never safe_to_send_secrets." } },
      required: ["providers", "custom_trust_anchors"],
    },
    annotations: { ...READ_ONLY, openWorldHint: false },
  },
  {
    name: "verify_enclave",
    title: "Verify an enclave's attestation evidence",
    description:
      "Check attestation evidence you fetched from an enclave, confidential VM, sandbox or endpoint, before you send it secrets. Verifies the hardware vendor's signature chain up to pinned roots, that the enclave is not in debug mode, that the evidence is bound to the values in expect, and that the measurements satisfy policy. Missing vendor collateral (Intel PCS, AMD KDS) is fetched by this server. " +
      "Act on safe_to_send_secrets in the answer, not on your reading of the text. " +
      "What a pass does not show: with policy.measurements \"any\" it shows genuine hardware, not which software runs on it; a nonce or channel value you did not choose or observe yourself shows nothing about freshness; and it says nothing about a channel other than the one the evidence is bound to. " +
      "A provider's own claim that it is verified is never read. The time and the trust anchors are this server's and cannot be passed.",
    inputSchema: {
      type: "object",
      properties: {
        request: {
          type: "object",
          description: "The universal request. Fields other than these are refused.",
          properties: {
            provider: text("A provider id from list_providers, e.g. \"aws-nitro\", \"gcp-cvm\", \"phala-dstack\", \"sandbox\", \"browser-tee\", \"custom\"."),
            evidence: { type: "object", description: "The evidence in that provider's shape (see list_providers), bytes as hex or as base64 with a \"base64:\" prefix." },
            expect: EXPECT,
            policy: POLICY,
            binding: BINDING,
            collateral: { type: "object", description: "Vendor collateral you already hold: {\"tdx\": …} or {\"snp_certs\": [PEM or hex, …]}. Leave it out and this server fetches it." },
          },
          required: ["provider", "evidence"],
        },
      },
      required: ["request"],
      additionalProperties: false,
    },
    outputSchema: VERDICT_OUTPUT,
    annotations: { ...READ_ONLY, openWorldHint: true },
  },
  {
    name: "verify_attestation",
    title: "Verify attestation evidence and the workload it runs",
    description:
      "The check of verify_enclave with the fields at the top level, and with the workload to expect: use it for \"browser-tee\", and for any provider (GCP, AWS Nitro, Phala/dstack, Tank, sandbox, custom) whose guest binds a workload digest into its evidence. Give expected_workload_digest, workload_manifest, or both; the \"workload/v1\" binding is then the default, and it needs expect.tls_exporter, expect.nonce and expect.public_key (the session's 32-byte key), and evidence.workload_digest (the digest the endpoint answered with). " +
      "policy.measurements must pin the guest itself: the guest writes the digest, so \"any\" is refused with a workload. Act on safe_to_send_secrets in the answer. A valid manifest never makes up for hardware evidence that fails. The time and the trust anchors are this server's and cannot be passed.",
    inputSchema: {
      type: "object",
      properties: {
        provider: text("A provider id from list_providers, e.g. \"browser-tee\", \"gcp-cvm\", \"aws-nitro\", \"phala-dstack\", \"tank\", \"sandbox\", \"custom\"."),
        evidence: { type: "object", description: "The evidence in that provider's shape (see list_providers), with workload_digest for a workload check." },
        expected_workload_digest: text(WORKLOAD_DIGEST),
        workload_manifest: WORKLOAD_MANIFEST,
        expect: EXPECT,
        policy: POLICY,
        binding: BINDING,
        collateral: { type: "object", description: "Vendor collateral you already hold. Leave it out and this server fetches it." },
      },
      required: ["provider", "evidence", "expect", "policy"],
      additionalProperties: false,
    },
    outputSchema: VERDICT_OUTPUT,
    annotations: { ...READ_ONLY, openWorldHint: true },
  },
  {
    name: "verify_quote",
    title: "Verify a raw hardware quote",
    description:
      "Check one raw piece of hardware evidence when no provider adapter fits: an Intel TDX quote, an AMD SEV-SNP report or an AWS Nitro attestation document. Give exactly the field for the hardware: quote for tdx, report (and optionally certs) for sev-snp, document for nitro. expect and policy are required, because a quote bound to nothing you chose could be a replay and a quote with no measurement policy says nothing about the software. " +
      "Act on safe_to_send_secrets in the answer. With policy.measurements \"any\" a pass shows genuine hardware, not which software runs on it. The time and the trust anchors are this server's and cannot be passed.",
    inputSchema: {
      type: "object",
      properties: {
        hardware: { type: "string", enum: ["tdx", "sev-snp", "nitro"] },
        quote: text("tdx: the quote, hex or base64 with a \"base64:\" prefix."),
        report: text("sev-snp: the attestation report, hex or base64 with a \"base64:\" prefix."),
        certs: { type: "array", items: { type: "string" }, description: "sev-snp: the VCEK or VLEK certificate and AMD's chain, PEM or hex, in any order. Left out, they are fetched from AMD (a VLEK certificate cannot be: get it from the cloud provider)." },
        document: text("nitro: the COSE_Sign1 attestation document, hex or base64 with a \"base64:\" prefix."),
        expect: EXPECT,
        policy: POLICY,
        binding: BINDING,
      },
      required: ["hardware", "expect", "policy"],
      additionalProperties: false,
    },
    outputSchema: VERDICT_OUTPUT,
    annotations: { ...READ_ONLY, openWorldHint: true },
  },
  {
    name: "verify_provider",
    title: "Check a confidential-inference provider live",
    description:
      "Fetch and verify, right now, the attestation of a model served by a provider with a public attestation API: \"near\" (NEAR AI Cloud) or \"venice\". This server makes a fresh nonce, fetches the evidence with its own API key, and checks the Intel TDX quote, the NVIDIA GPU evidence and the bindings. " +
      "What a pass does not show: the measurements are pinned on first use by this server, not reviewed by anybody; and a prompt is protected only when it is sealed to the attested key or sent over TLS pinned to the attested gateway, which the provider's plain API does not do for you. " +
      "API keys are the server operator's: never put a key in a tool call. For any other provider, fetch the evidence from its endpoint with your own nonce and call verify_enclave.",
    inputSchema: {
      type: "object",
      properties: {
        provider: text("\"near\" or \"venice\"."),
        model: text("The exact model id as the provider lists it."),
      },
      required: ["provider", "model"],
      additionalProperties: false,
    },
    outputSchema: LIVE_OUTPUT,
    annotations: { ...READ_ONLY, idempotentHint: false, openWorldHint: true },
  },
];

/** Frozen all the way down: whoever is handed the list cannot change what calls are checked against. */
function freeze(value) {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) freeze(child);
  }
  return value;
}

for (const tool of DEFINITIONS) {
  assertCheckable(tool.inputSchema, `${tool.name} input`);
  assertCheckable(tool.outputSchema, `${tool.name} output`);
}
freeze(DEFINITIONS);

/** The field each hardware kind takes in verify_quote, and its place in canonical evidence. */
const QUOTE_FIELDS = { tdx: "quote", "sev-snp": "report", nitro: "document" };

/** verify_quote's arguments as a request for the `custom` provider, or the reason they are not one. */
function quoteRequest(args) {
  const field = QUOTE_FIELDS[args.hardware];
  if (args[field] === undefined) return { wrong: `hardware "${args.hardware}" needs ${field}` };
  for (const [hardware, other] of Object.entries(QUOTE_FIELDS)) {
    if (other !== field && args[other] !== undefined) return { wrong: `${other} is evidence for ${hardware}, and hardware says "${args.hardware}": give ${field} only` };
  }
  if (args.certs !== undefined && args.hardware !== "sev-snp") return { wrong: "certs go with a sev-snp report only" };
  const evidence =
    args.hardware === "tdx"
      ? { tdx: { quote: args.quote } }
      : args.hardware === "sev-snp"
        ? { snp: { report: args.report, ...(args.certs && args.certs.length > 0 ? { certs: args.certs } : {}) } }
        : { nitro: { document: args.document } };
  return { request: { provider: "custom", evidence, expect: args.expect, policy: args.policy, ...(args.binding !== undefined ? { binding: args.binding } : {}) } };
}

/** verify_attestation's arguments as a universal request, or the reason they are not one. */
function attestationRequest({ expected_workload_digest: digest, workload_manifest: manifest, ...request }) {
  if (digest !== undefined && request.expect.workload_digest !== undefined) return { wrong: "give expected_workload_digest or expect.workload_digest, not both" };
  if (manifest !== undefined && request.policy.workload_manifest !== undefined) return { wrong: "give workload_manifest or policy.workload_manifest, not both" };
  const expect = { ...request.expect, ...(digest !== undefined ? { workload_digest: digest } : {}) };
  const policy = { ...request.policy, ...(manifest !== undefined ? { workload_manifest: manifest } : {}) };
  const pinned = expect.workload_digest !== undefined || policy.workload_manifest !== undefined;
  return { request: { ...request, expect, policy, ...(pinned && request.binding === undefined ? { binding: "workload/v1" } : {}) } };
}

const LIVE_CAVEATS = {
  all: [
    "The measurements are pinned on first use by this server and compared on later checks; nobody reviewed the software they stand for.",
    "A prompt is protected only when it is sealed to the attested key or sent over TLS pinned to the attested gateway. A plain call to the provider's API after this check is not.",
    "The GPU evidence is checked by NVIDIA's service and is not bound to the TDX enclave.",
  ],
  venice: ["Venice's wire does not bind the key that signs replies to the enclave."],
};

const withDeadline = (work, ms) =>
  new Promise((resolve, reject) => {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      const error = Object.assign(new Error(`no answer within ${Math.round(ms / 1000)} seconds`), { code: "network_error", retryable: true });
      controller.abort(error);
      reject(error);
    }, ms);
    Promise.resolve().then(() => work(controller.signal)).then(
      (value) => (clearTimeout(timer), resolve(value)),
      (error) => (clearTimeout(timer), reject(error)),
    );
  });

/**
 * @param {{
 *   verifier: import("@tzarebczan/tee-attest-router").Verifier,
 *   fetches: boolean,
 *   attest?: (call: { provider: string, model: string, apiKey: string, signal: AbortSignal }) => Promise<any>,
 *   apiKeys?: Record<string, string | undefined>,
 *   attestTimeoutMs?: number,
 * }} options
 */
export function createTools({ verifier, fetches, attest, apiKeys = {}, attestTimeoutMs = 90_000 }) {
  async function verdictTool(request) {
    let answer;
    try {
      answer = await verifier.verify(request);
    } catch {
      // The engine or the clock failed: nothing was judged, and that is never a pass.
      answer = { verdict: refusal("verifier_unavailable", "the verifier could not be run", typeof request?.provider === "string" ? request.provider : ""), collateral: "none" };
    }
    return adviseVerdict({ verdict: answer.verdict, collateral: answer.collateral, request, fetches });
  }

  const refused = (message, provider) => adviseVerdict({ verdict: refusal("unsupported_request", message, provider), collateral: "none", fetches });

  async function liveTool({ provider, model }) {
    const base = { verified: false, safe_to_send_secrets: false, provider: Object.hasOwn(LIVE_PROVIDERS, provider) ? provider : "", model: clean(model, 200), trust_anchors: "production", enclaves: [], failures: [], caveats: [] };
    const failed = (code, message, retryable, nextStep) => adviseLive({ ...base, result: code, error: { code, message, retryable }, next_step: nextStep });
    if (!Object.hasOwn(LIVE_PROVIDERS, provider)) {
      let known = false;
      try {
        known = verifier.providers().some((entry) => entry.id === provider);
      } catch {
        known = false;
      }
      return failed(
        "unsupported_request",
        known ? `this server cannot fetch ${provider} evidence itself: only near and venice have a public attestation API it knows` : "that is not a provider this server can check live: only near and venice are",
        false,
        "Make a fresh random nonce of your own, ask the endpoint for attestation evidence bound to it (and to your TLS connection or key, where it offers that), then call verify_enclave with the provider id from list_providers, the evidence, expect and policy.",
      );
    }
    const variable = LIVE_PROVIDERS[provider];
    const apiKey = apiKeys[provider];
    if (typeof apiKey !== "string" || apiKey === "") {
      return failed("verifier_unavailable", `this server has no API key for ${provider}: its operator sets ${variable} in the server's environment`, false, `Ask the person who runs this server to set ${variable}. Do not put an API key in a tool call. Until a check passes, do not send secrets.`);
    }
    if (!attest) return failed("verifier_unavailable", "this server was built without a live attestation client", false, "Fetch the evidence yourself with your own nonce and call verify_enclave.");

    // Whatever the library or the provider says in an error, the key is not repeated in it.
    const scrub = (value) => clean(String(value ?? "").split(apiKey).join("[api key]"));
    let attestation;
    try {
      attestation = await withDeadline((signal) => attest({ provider, model, apiKey, signal }), attestTimeoutMs);
    } catch (error) {
      const code = typeof error?.code === "string" ? clean(error.code, 40) : "verifier_unavailable";
      if ((code === "attestation_rejected" || code === "measurements_changed") && Array.isArray(error.failures)) {
        return adviseLive({
          ...base,
          result: code,
          failures: error.failures.slice(0, 32).map(scrub),
          next_step:
            code === "measurements_changed"
              ? "The provider now runs software other than what this server pinned. Do not send secrets; a person who can review the change decides whether to accept it."
              : "Do not send secrets to this provider's model. Checking again later is fine; a pass must come from a new check.",
        });
      }
      const retryable = error?.retryable === true;
      return failed(code, typeof error?.code === "string" ? scrub(error.message) : "the live check could not be run", retryable, retryable ? "Call again shortly. This is not a rejection and not a pass." : "Nothing was verified. Do not send secrets.");
    }

    const enclaves = [...(attestation?.gateway ? [attestation.gateway] : []), ...(Array.isArray(attestation?.models) ? attestation.models : [])].map((enclave) => ({
      role: enclave.role === "gateway" ? "gateway" : "model",
      ok: enclave.ok === true,
      signing_address: clean(enclave.signingAddress, 100),
      tcb_status: clean(enclave.tcbStatus, 60),
      measurements: {
        mr_td: clean(enclave.measurements?.mrTd, 200),
        compose_hash: clean(enclave.measurements?.composeHash, 200),
        os_image_hash: clean(enclave.measurements?.osImageHash, 200),
        app_id: clean(enclave.measurements?.appId, 200),
      },
      checks: (Array.isArray(enclave.checks) ? enclave.checks : []).map((check) => ({ name: clean(check.name, 40), ok: check.ok === true, optional: check.optional === true, detail: scrub(check.detail) })),
    }));
    // The library resolves only for a pass; what it returned is still held to that here.
    const gatewayOk = !attestation?.gateway || attestation.gateway.ok === true;
    const verified = gatewayOk && enclaves.some((enclave) => enclave.role === "model" && enclave.ok);
    if (!verified) return adviseLive({ ...base, result: "attestation_rejected", enclaves, failures: ["no model enclave passed every check"], next_step: "Do not send secrets to this provider's model." });
    return adviseLive({
      ...base,
      verified: true,
      safe_to_send_secrets: safeToSend(true, base.trust_anchors),
      result: "ok",
      enclaves,
      nonce: clean(attestation.nonce, 200),
      verified_at: clean(attestation.verifiedAt, 60),
      caveats: [...LIVE_CAVEATS.all, ...(LIVE_CAVEATS[provider] ?? [])],
    });
  }

  const handlers = {
    list_providers: async () => {
      const providers = verifier.providers().map((entry) => ({ ...entry, live_check: Object.hasOwn(LIVE_PROVIDERS, entry.id) }));
      return { structured: { providers, custom_trust_anchors: verifier.customAnchors }, text: describeProviders(providers, { customAnchors: verifier.customAnchors }), isError: false };
    },
    verify_enclave: ({ request }) => verdictTool(request),
    verify_attestation: (args) => {
      const { request, wrong } = attestationRequest(args);
      return wrong ? refused(wrong, args.provider) : verdictTool(request);
    },
    verify_quote: (args) => {
      const { request, wrong } = quoteRequest(args);
      return wrong ? refused(wrong, "custom") : verdictTool(request);
    },
    verify_provider: liveTool,
  };

  /** What a call with arguments that do not fit the tool's schema gets: a refusal the model can read and correct. */
  const misfit = {
    list_providers: (message) => ({ structured: undefined, text: `The call was refused (unsupported_request): ${message}. list_providers takes no arguments.`, isError: true }),
    verify_enclave: (message) => refused(message),
    verify_attestation: (message) => refused(message),
    verify_quote: (message) => refused(message, "custom"),
    verify_provider: (message) =>
      adviseLive({ verified: false, safe_to_send_secrets: false, provider: "", model: "", result: "unsupported_request", trust_anchors: "production", enclaves: [], failures: [], caveats: [], error: { code: "unsupported_request", message, retryable: false }, next_step: "Pass provider (\"near\" or \"venice\") and model, both strings, and nothing else. API keys, the time and the trust anchors are this server's and cannot be passed in a call." }),
  };

  return {
    definitions: DEFINITIONS,
    has: (name) => Object.hasOwn(handlers, name),
    /**
     * Run a tool. Arguments that do not fit its schema are answered as a refusal, not thrown:
     * the model reads why and can correct itself.
     *
     * @returns {Promise<{ structured: object | undefined, text: string, isError: boolean }>}
     */
    async call(name, args) {
      const tool = DEFINITIONS.find((definition) => definition.name === name);
      const wrong = violation(tool.inputSchema, args, "");
      const answer = wrong ? misfit[name](wrong) : await handlers[name](args);
      if (answer.structured !== undefined) {
        // What goes out fits the schema that was promised, or nothing goes out.
        const broken = violation(tool.outputSchema, answer.structured, "result");
        if (broken) throw new Error(`${name} made a result that does not fit its output schema: ${broken}`);
      }
      return answer;
    },
  };
}
