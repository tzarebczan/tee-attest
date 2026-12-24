// The Attestor: fresh nonce, every check on every enclave, measurement policy,
// and a short-lived cache with single flight. It never sends a prompt.
import { AttestationRejected, TeeError } from "./errors.js";
import { DEFAULT_POLICY, validatePolicy, verifyEnclave } from "./enclave.js";
import { freshNonce } from "./hex.js";
import { judgeMeasurements, memoryPins, validateMeasurementPolicy, withPinLock } from "./pins.js";
import { defaultVerifiers } from "./verifiers.js";
export function formatAttestation(a, ok) {
    const lines = [`${a.provider} ${a.model}: ${ok ? "VERIFIED" : "REJECTED"}  (nonce ${a.nonce.slice(0, 16)}…)`];
    for (const e of [...(a.gateway ? [a.gateway] : []), ...a.models]) {
        lines.push(`  ${e.role} ${e.signingAddress}  compose ${e.measurements.composeHash.slice(0, 16)}  ${e.ok ? "ok" : "REJECTED"}`);
        for (const c of e.checks)
            lines.push(`    ${c.ok ? "pass" : c.optional ? "skip" : "FAIL"}  ${c.name.padEnd(15)} ${c.detail}`);
    }
    return lines.join("\n");
}
export class Attestor {
    verifiers;
    policy;
    #measurements;
    #pins;
    #fetch;
    #onReceipt;
    #observeTls;
    #cache = new Map();
    #inflight = new Map();
    #generation = 0;
    constructor(options = {}) {
        this.verifiers = options.verifiers ?? defaultVerifiers();
        this.policy = validatePolicy({ ...DEFAULT_POLICY, ...options.policy });
        this.#measurements = validateMeasurementPolicy(options.measurements ?? {});
        this.#pins = this.#measurements.pins === false ? undefined : (this.#measurements.pins ?? memoryPins());
        this.#fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
        this.#onReceipt = options.onReceipt;
        this.#observeTls = options.observeGatewayTls ?? this.verifiers.tlsSpki !== undefined;
    }
    receipt(receipt) {
        try {
            this.#onReceipt?.(receipt);
        }
        catch {
            // A receipt sink's failure is not a verdict.
        }
    }
    /** Verify now, with a fresh nonce. Resolves only when the gateway (if any) and at least one model enclave pass. Every attempt emits one receipt. */
    async attest(provider, model, { signal } = {}) {
        const nonce = freshNonce();
        try {
            return await this.#attest(provider, model, nonce, signal);
        }
        catch (error) {
            if (!(error instanceof AttestationRejected)) {
                const code = error?.code ?? "evidence_malformed";
                const message = error?.message ?? String(error);
                this.receipt({ kind: "attestation", at: new Date().toISOString(), ok: false, provider: provider.id, model, nonce, failures: [`${code}: ${message}`], report: message });
                if (!(error instanceof TeeError))
                    throw new TeeError("evidence_malformed", `${provider.id}/${model}: ${message}`, { cause: error });
            }
            throw error;
        }
    }
    async #attest(provider, model, nonce, signal) {
        const checkCancelled = () => {
            if (signal?.aborted)
                throw new TeeError("network_error", "attestation cancelled", { retryable: true, cause: signal.reason });
        };
        checkCancelled();
        const fetchEvidence = signal
            ? (input, init) => {
                const other = init?.signal ?? (input instanceof Request ? input.signal : undefined);
                return this.#fetch(input, { ...init, signal: other ? AbortSignal.any([signal, other]) : signal });
            }
            : this.#fetch;
        const evidence = await provider.fetchEvidence(model, nonce, fetchEvidence);
        checkCancelled();
        const verify = (role, raw) => verifyEnclave(raw, { role, nonce, ...(role === "gateway" && this.#observeTls && provider.gatewayTlsHost ? { tlsHost: provider.gatewayTlsHost } : {}) }, this.verifiers, this.policy);
        const [gateway, models] = await Promise.all([
            evidence.gateway ? verify("gateway", evidence.gateway) : Promise.resolve(undefined),
            Promise.all(evidence.models.map((raw) => verify("model", raw))),
        ]);
        const all = [...(gateway ? [gateway] : []), ...models];
        const passing = all.filter((e) => e.ok);
        // Read, judge and (on acceptance) write the pins as one step.
        return withPinLock(this.#pins, async () => {
            checkCancelled();
            const judgement = await judgeMeasurements(this.#measurements, this.#pins, provider.id, model, passing);
            const judged = new Map(passing.map((e, i) => [e, judgement.verdicts[i]]));
            const withMeasurements = (e) => {
                const verdict = judged.get(e);
                if (!verdict)
                    return e;
                const check = { name: "measurements", ok: verdict.ok, detail: verdict.detail };
                return { ...e, checks: [...e.checks, check], ok: verdict.ok };
            };
            const finalGateway = gateway ? withMeasurements(gateway) : undefined;
            const finalModels = models.map(withMeasurements);
            const trusted = [...(finalGateway ? [finalGateway] : []), ...finalModels].filter((e) => e.ok);
            // A gateway that is present must pass; models need at least one passing replica.
            const ok = (finalGateway?.ok ?? true) && finalModels.some((e) => e.ok);
            const summary = { provider: provider.id, model, nonce, ...(finalGateway ? { gateway: finalGateway } : {}), models: finalModels };
            const report = formatAttestation(summary, ok);
            const at = new Date().toISOString();
            if (!ok) {
                const failed = [...(finalGateway ? [finalGateway] : []), ...finalModels].flatMap((e) => e.checks.filter((c) => !c.ok && !c.optional).map((c) => ({ e, c })));
                const failures = failed.map(({ e, c }) => `${e.role} ${e.signingAddress}: ${c.name}: ${c.detail}`);
                if (finalModels.length === 0)
                    failures.push("the provider returned no model enclave evidence");
                // Decided from the check names, never from text.
                const changed = finalModels.length > 0 && failed.length > 0 && failed.every(({ c }) => c.name === "measurements");
                this.receipt({ kind: "attestation", at, ok, provider: provider.id, model, nonce, failures, report });
                throw new AttestationRejected(provider.id, model, failures, report, changed ? "measurements_changed" : "attestation_rejected");
            }
            checkCancelled();
            await judgement.commit();
            this.receipt({ kind: "attestation", at, ok, provider: provider.id, model, nonce, failures: [], report });
            return deepFreeze({ ...summary, verifiedAt: at, trusted });
        });
    }
    /** As `attest`, reusing a passing result younger than `ttlMs` (0: never reuse). Concurrent callers share one check. Rejections are never cached. */
    attestCached(provider, model, ttlMs) {
        const key = `${provider.id}:${provider.baseUrl}:${model}`;
        const hit = this.#cache.get(key);
        if (hit && ttlMs > 0 && Date.now() - hit.at < ttlMs)
            return Promise.resolve(hit.value);
        const flight = this.#inflight.get(key);
        if (flight && flight.generation === this.#generation)
            return flight.run;
        const generation = this.#generation;
        const run = this.attest(provider, model).then((value) => {
            // An invalidate() while this ran means its answer is not to be reused.
            if (generation === this.#generation)
                this.#cache.set(key, { at: Date.now(), value });
            return value;
        });
        const entry = { generation, run };
        this.#inflight.set(key, entry);
        void run.then(() => this.#inflight.get(key) === entry && this.#inflight.delete(key), () => this.#inflight.get(key) === entry && this.#inflight.delete(key));
        return run;
    }
    /** Forget cached results (e.g. after a reply failed its signature check). A check already running is not reused afterwards. */
    invalidate(provider, model) {
        this.#generation++;
        if (!provider)
            this.#cache.clear();
        else if (model !== undefined)
            this.#cache.delete(`${provider.id}:${provider.baseUrl}:${model}`);
        else
            for (const key of [...this.#cache.keys()])
                if (key.startsWith(`${provider.id}:${provider.baseUrl}:`))
                    this.#cache.delete(key);
    }
}
function deepFreeze(value) {
    if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
        Object.freeze(value);
        for (const inner of Object.values(value))
            deepFreeze(inner);
    }
    return value;
}
//# sourceMappingURL=attestor.js.map