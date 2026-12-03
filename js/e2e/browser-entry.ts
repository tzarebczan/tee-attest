// Runs inside Chromium. Everything goes through the page's own origin (a proxy
// that adds the API key), exactly as a web app would deploy it.
import { Attestor, createAttestedFetch, defaultVerifiers, near, storagePins } from "../src/index.ts";

const origin = location.origin;
const out: Record<string, unknown> = {};
(window as unknown as { run: () => Promise<unknown> }).run = async () => {
  const attestor = new Attestor({
    verifiers: defaultVerifiers({ dcap: { pccsUrl: `${origin}/attestation/intel` }, nras: { url: `${origin}/attestation/nvidia/attest`, jwksUrl: `${origin}/attestation/nvidia/jwks` } }),
    measurements: { pins: storagePins(localStorage) },
  });
  const provider = near({ baseUrl: `${origin}/near/v1` });
  const model = "Qwen/Qwen3.8-27B";
  const a = await attestor.attest(provider, model);
  out.attest = { trusted: a.trusted.length, failed: [...(a.gateway ? [a.gateway] : []), ...a.models].flatMap((e) => e.checks.filter((c) => !c.ok).map((c) => `${e.role}:${c.name}${c.optional ? "(optional)" : ""}`)) };
  const f = createAttestedFetch({ attestor, provider });
  const r = await f(`${provider.baseUrl}/chat/completions`, {
    method: "POST",
    body: JSON.stringify({ model, messages: [{ role: "user", content: "My codeword is MARMALADE-77. Reply with only: ok" }], max_tokens: 600 }),
  });
  const body = await r.json();
  out.chat = { status: r.status, content: body.choices?.[0]?.message?.content, binding: f.last?.binding, detail: f.last?.detail };
  out.pins = Object.keys(localStorage).filter((k) => k.startsWith("tee-attest:pins:"));
  return out;
};
