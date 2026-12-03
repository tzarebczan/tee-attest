#!/usr/bin/env node
// tee-attest verify: is this provider/model verifiably usable right now?
//
//   tee-attest verify --provider near|venice --model <exact id> [--canary] [--require exact|signer]
//                     [--pins <file>] [--timeout <seconds>]
//
// Keys come from NEAR_API_KEY / VENICE_API_KEY. Prints one JSON object on stdout:
//   { schema_version, provider, model, ok, attestation, inference, error }
// Exit 0: every requested check passed. 1: rejected (attestation or reply).
// 2: infrastructure or configuration (retry or fix setup). 3: the canary was refused for billing (HTTP 402).
// Without --canary nothing is sent to the model: a fresh attestation only.
import { parseArgs } from "node:util";
import { Attestor } from "./attestor.js";
import { isTeeError, TeeError } from "./errors.js";
import { filePins, pinnedFetchFactory, tlsSpki } from "./node.js";
import { near } from "./providers/near.js";
import { venice } from "./providers/venice.js";
import { createAttestedFetch } from "./transport.js";
import { defaultVerifiers } from "./verifiers.js";
const SCHEMA_VERSION = 1;
async function main() {
    const { values, positionals } = parseArgs({
        allowPositionals: true,
        options: {
            provider: { type: "string" },
            model: { type: "string" },
            canary: { type: "boolean", default: false },
            require: { type: "string", default: "exact" },
            pins: { type: "string" },
            timeout: { type: "string", default: "90" },
            help: { type: "boolean", short: "h", default: false },
        },
    });
    const out = { schema_version: SCHEMA_VERSION, provider: values.provider ?? null, model: values.model ?? null, ok: false, attestation: null, inference: null, error: null };
    const finish = (code) => {
        process.stdout.write(`${JSON.stringify(out)}\n`);
        return code;
    };
    if (values.help || positionals[0] !== "verify" || !values.provider || !values.model) {
        process.stderr.write("usage: tee-attest verify --provider near|venice --model <exact id> [--canary] [--require exact|signer] [--pins file] [--timeout s]\n");
        out.error = { code: "unsupported_request", retryable: false, message: "usage" };
        return finish(2);
    }
    const keyName = values.provider === "near" ? "NEAR_API_KEY" : values.provider === "venice" ? "VENICE_API_KEY" : undefined;
    if (!keyName) {
        out.error = { code: "unsupported_request", retryable: false, message: `unknown provider ${values.provider}` };
        return finish(2);
    }
    const apiKey = process.env[keyName];
    if (!apiKey) {
        out.error = { code: "unsupported_request", retryable: false, message: `set ${keyName}` };
        return finish(2);
    }
    const provider = values.provider === "near" ? near({ apiKey }) : venice({ apiKey });
    const receipts = [];
    const attestor = new Attestor({
        verifiers: defaultVerifiers({ tlsSpki }),
        onReceipt: (r) => receipts.push(r),
        ...(values.pins ? { measurements: { pins: filePins(values.pins) } } : {}),
    });
    const timeout = AbortSignal.timeout(Number(values.timeout) * 1000);
    const run = async () => {
        const a = await attestor.attest(provider, values.model);
        out.attestation = {
            ok: true,
            nonce: a.nonce,
            verified_at: a.verifiedAt,
            enclaves: [...(a.gateway ? [a.gateway] : []), ...a.models].map((e) => ({
                role: e.role,
                signing_address: e.signingAddress,
                ok: e.ok,
                tcb_status: e.tcbStatus,
                measurements: { mr_td: e.measurements.mrTd, compose_hash: e.measurements.composeHash, os_image_hash: e.measurements.osImageHash, app_id: e.measurements.appId },
                checks: e.checks.map((c) => ({ name: c.name, ok: c.ok, optional: c.optional === true, detail: c.detail })),
            })),
        };
        if (!values.canary)
            return 0;
        const wire = provider.wires.includes("e2ee") ? "e2ee" : "tls-pinned-gateway";
        const f = createAttestedFetch({
            attestor,
            provider,
            wire,
            require: values.require,
            ...(wire === "tls-pinned-gateway" ? { pinnedFetch: await pinnedFetchFactory() } : {}),
        });
        const body = JSON.stringify({ model: values.model, messages: [{ role: "user", content: "Reply with exactly the word: pong" }] });
        const response = await f(`${provider.baseUrl}/chat/completions`, { method: "POST", body, signal: timeout });
        if (response.status === 402) {
            out.inference = { ok: false, http_status: 402, detail: "billing: the account has no credit" };
            return 3;
        }
        if (!response.ok) {
            out.inference = { ok: false, http_status: response.status, detail: (await response.text()).slice(0, 300) };
            out.error = { code: "network_error", retryable: response.status >= 500 || response.status === 429, message: `HTTP ${response.status}` };
            return 2;
        }
        const reply = (await response.json());
        const p = f.last;
        out.inference = { ok: true, binding: p?.binding, signer: p?.signer ?? null, response_id: p?.responseId ?? null, request_hash: p?.requestHash, response_hash: p?.responseHash, reply: reply.choices?.[0]?.message?.content ?? null };
        return 0;
    };
    try {
        const code = await Promise.race([
            run(),
            new Promise((_, reject) => timeout.addEventListener("abort", () => reject(new TeeError("network_error", `timed out after ${values.timeout} s`, { retryable: true })), { once: true })),
        ]);
        out.ok = code === 0;
        return finish(code);
    }
    catch (error) {
        const tee = isTeeError(error) ? error : undefined;
        out.error = { code: tee?.code ?? "unexpected", retryable: tee?.retryable ?? false, message: error?.message ?? String(error), ...(tee && "failures" in tee ? { failures: tee.failures } : {}) };
        const attestationReceipt = receipts.find((r) => r.kind === "attestation");
        if (!out.attestation && attestationReceipt?.kind === "attestation")
            out.attestation = { ok: false, nonce: attestationReceipt.nonce, failures: attestationReceipt.failures };
        const rejected = tee && ["attestation_rejected", "measurements_changed", "signature_mismatch", "signature_unavailable", "reply_unsealed", "e2ee_failed"].includes(tee.code);
        return finish(rejected ? 1 : 2);
    }
}
main().then((code) => process.exit(code), (error) => {
    process.stderr.write(`${String(error)}\n`);
    process.exit(2);
});
//# sourceMappingURL=cli.js.map