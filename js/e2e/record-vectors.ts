// Regenerate spec/vectors/*.json: deterministic crypto vectors, plus live dstack
// evidence (recorded once, then checked offline by every language's tests).
// Run: node --env-file=<keys> e2e/record-vectors.ts [--live]

import { mkdirSync, writeFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { e2eeEncrypt, ethAddress, normalisePublicKey, recoverEip191Signer, signEip191 } from "../src/crypto.ts";
import { composeHashOf, decodeEventLog, replayRtmr3 } from "../src/dstack.ts";
import { concat, freshNonce, fromHex, toHex, utf8 } from "../src/hex.ts";
import { dcapVerifier, near, venice } from "../src/index.ts";

const out = new URL("../../spec/vectors/", import.meta.url);
mkdirSync(out, { recursive: true });
const save = (name: string, value: unknown) => writeFileSync(new URL(name, out), `${JSON.stringify(value, null, 2)}\n`);

// --- crypto ---
const secret = fromHex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
const pub = toHex(secp256k1.getPublicKey(secret, false));
const client = fromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
const clientPub = toHex(secp256k1.getPublicKey(client, false));
const text = "Qwen/Qwen3.8-27B:aa:bb";
const sig = signEip191(text, secret);
const v3Base = concat(utf8("nearai-e2ee-request-v3"), new Uint8Array([1]), fromHex(clientPub));
const v3Aad = concat(v3Base, new Uint8Array([0]), utf8("messages[].content"));
save("crypto.json", {
  description: "secp256k1 helpers. e2ee ciphertexts are sealed TO `recipient_secret`'s public key; decrypting with it must give `plaintext`. Fresh randomness means you cannot reproduce ciphertexts, only open them.",
  eth_address: [{ public_key: pub, address: ethAddress(fromHex(pub)) }, { public_key: pub.slice(2), address: ethAddress(fromHex(normalisePublicKey(pub.slice(2))!)) }],
  eip191: [{ text, signature: sig, signer: recoverEip191Signer(text, sig) }],
  e2ee: [
    { codec: "dstack-v1", recipient_secret: toHex(secret), aad_hex: "", plaintext: "hello enclave", ciphertext: e2eeEncrypt("hello enclave", pub) },
    { codec: "dstack-v1", recipient_secret: toHex(secret), aad_hex: "", plaintext: "ünïcødé ✓", ciphertext: e2eeEncrypt("ünïcødé ✓", pub) },
    {
      codec: "nearai-v3",
      recipient_secret: toHex(secret),
      client_public_key: clientPub,
      field: "messages[].content",
      aad_hex: toHex(v3Aad),
      plaintext: "hello v3",
      ciphertext: e2eeEncrypt("hello v3", pub, v3Aad),
    },
  ],
  e2ee_must_fail: [
    { why: "wrong aad", recipient_secret: toHex(secret), aad_hex: toHex(v3Base), ciphertext: e2eeEncrypt("x", pub, v3Aad) },
  ],
});

if (process.argv.includes("--live")) {
  const tdx = dcapVerifier();
  for (const [name, provider, model] of [
    ["venice", venice({ apiKey: process.env.VENICE_API_KEY }), "e2ee-qwen3-8-27b"],
    ["near", near({ apiKey: process.env.NEAR_API_KEY }), "Qwen/Qwen3.8-27B"],
  ] as const) {
    const nonce = freshNonce();
    const evidence = await provider.fetchEvidence(model, nonce, fetch);
    const enclaves = [...(evidence.gateway ? [["gateway", evidence.gateway] as const] : []), ...evidence.models.slice(0, 1).map((m) => ["model", m] as const)];
    const cases = [];
    for (const [role, raw] of enclaves) {
      const facts = await tdx(raw.intel_quote);
      const tcb = (typeof raw.info?.tcb_info === "string" ? JSON.parse(raw.info.tcb_info) : raw.info?.tcb_info) as { event_log?: unknown; app_compose?: string };
      const events = decodeEventLog(raw.event_log ?? tcb.event_log);
      // GPU evidence is large and verified by NVIDIA's service; vectors carry only its nonce.
      const slim = { ...raw, nvidia_payload: raw.nvidia_payload ? JSON.stringify({ nonce: JSON.parse(raw.nvidia_payload).nonce, omitted: true }) : null };
      for (const k of ["compose_manager_attestation", "ohttp_attestation", "server_verification", "tls_certificate"]) delete (slim as Record<string, unknown>)[k];
      cases.push({
        role,
        report: slim,
        quote_facts: {
          tcb_status: facts.tcbStatus,
          advisory_ids: facts.advisoryIds,
          debug_enabled: facts.debugEnabled,
          report_data: toHex(facts.reportData),
          mr_td: toHex(facts.mrTd),
          mr_config_id: toHex(facts.mrConfigId),
          rt_mr3: toHex(facts.rtMr3),
        },
        expected: { rtmr3: replayRtmr3(events), compose_hash: tcb.app_compose ? composeHashOf(tcb.app_compose) : null },
      });
    }
    save(`live-${name}.json`, {
      description: `Live ${name} evidence recorded ${new Date().toISOString()} for ${model}. quote_facts are what Intel DCAP verification of intel_quote returned that day; tests stub the quote verifier with them and run every other check for real.`,
      provider: name,
      model,
      nonce,
      cases,
    });
  }
}
console.log("vectors written");
