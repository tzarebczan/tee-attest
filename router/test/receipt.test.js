import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { canonicalJson, createCollateralSource, createRouter, generateReceiptKey, importReceiptKey, RECEIPT_TYPE, ReceiptError, signReceipt, verifyReceipt } from "../src/index.js";
import { call, clockAt, fakeVendors, milan, MILAN_NOW, vector } from "./helpers.js";

const engine = await Engine.load();
const b64url = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
const parts = (jws) => jws.split(".");
const decode = (part) => JSON.parse(Buffer.from(part, "base64url").toString());
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

const good = vector("snp.json", "real-milan-vcek");
const goodVerdict = engine.verify(good.request, good.host);
const subject = { verdict: goodVerdict, request: good.request, verifiedAt: good.host.now };

test("a receipt round trip: what was verified, for which request, signed with Ed25519", async () => {
  const key = await generateReceiptKey();
  const jws = await signReceipt(subject, key, { issuer: "router.example", now: MILAN_NOW });
  assert.deepEqual(decode(parts(jws)[0]), { alg: "EdDSA", typ: RECEIPT_TYPE, kid: key.kid });
  assert.equal(RECEIPT_TYPE, "tee-attest-receipt+jws");

  const payload = await verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW + 5 });
  assert.deepEqual(Object.keys(payload), ["iss", "iat", "engine", "provider", "hardware", "binding", "trust_anchors", "ok", "result", "checks", "measurements", "workload_digest", "expect", "evidence_sha256", "request_sha256", "verified_at"]);
  assert.equal(payload.iss, "router.example");
  assert.equal(payload.iat, MILAN_NOW);
  assert.equal(payload.verified_at, good.host.now);
  assert.deepEqual(payload.engine, goodVerdict.engine);
  assert.deepEqual([payload.provider, payload.hardware, payload.binding, payload.trust_anchors, payload.ok, payload.result], ["gcp-cvm", "sev-snp", "raw", "production", true, "ok"]);
  assert.deepEqual(payload.checks, good.expect.checks);
  assert.deepEqual(payload.measurements, goodVerdict.measurements);
  // Tied to this caller: the expected report data is in the receipt.
  assert.deepEqual(payload.expect, good.request.expect);
  assert.equal(payload.request_sha256, sha256(canonicalJson(good.request)));
  assert.equal(payload.evidence_sha256, sha256(canonicalJson(good.request.evidence)));

  // The same receipt against the key set a router publishes, and against the request itself.
  assert.deepEqual(await verifyReceipt(jws, { keys: [(await generateReceiptKey()).publicJwk, key.publicJwk] }, { now: MILAN_NOW, request: good.request }), payload);
  const other = { ...good.request, policy: { measurements: "any", allowed_tcb_statuses: ["UpToDate", "OutOfDate"] } };
  await assert.rejects(verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW, request: other }), { code: "request_mismatch" });
});

test("canonical JSON: keys sorted, no whitespace, the same for any key order", () => {
  assert.equal(canonicalJson({ b: [1, { z: null, a: "x" }], a: { d: true, c: 1.5 } }), '{"a":{"c":1.5,"d":true},"b":[1,{"a":"x","z":null}]}');
  assert.equal(canonicalJson({ "\u00e9": 1, e: 2, E: 3, "": 4 }), '{"":4,"E":3,"e":2,"\u00e9":1}');
  assert.equal(canonicalJson({ a: undefined, b: "\n\"" }), '{"b":"\\n\\""}');
  assert.equal(canonicalJson(JSON.parse('{"x":1,"a":2}')), canonicalJson(JSON.parse('{ "a" : 2, "x" : 1 }')));
  assert.throws(() => canonicalJson(undefined), TypeError);
});

test("the key id is the RFC 7638 thumbprint", async () => {
  // The example of RFC 8037 appendix A.3.
  const jwk = { kty: "OKP", crv: "Ed25519", d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };
  const key = await importReceiptKey(jwk);
  assert.equal(key.kid, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
  assert.deepEqual(key.publicJwk, { kty: "OKP", crv: "Ed25519", x: jwk.x, kid: key.kid, alg: "EdDSA", use: "sig" });
  assert.equal(key.publicJwk.d, undefined);
  assert.equal((await importReceiptKey(JSON.stringify(jwk))).kid, key.kid);
  // RFC 8037 A.4 signs with this key: a receipt signed here verifies with the public key alone.
  const jws = await signReceipt(subject, key, { now: MILAN_NOW });
  assert.equal((await verifyReceipt(jws, { kty: "OKP", crv: "Ed25519", x: jwk.x }, { now: MILAN_NOW })).ok, true);

  const generated = await generateReceiptKey();
  assert.equal((await importReceiptKey(generated.privateJwk)).kid, generated.kid);
  assert.match(generated.kid, /^[A-Za-z0-9_-]{43}$/);
});

test("a key that is not a whole Ed25519 private key is refused", async () => {
  const { privateJwk } = await generateReceiptKey();
  const other = (await generateReceiptKey()).privateJwk;
  for (const bad of [{ ...privateJwk, d: undefined }, { ...privateJwk, crv: "P-256" }, { ...privateJwk, kty: "EC" }, { ...privateJwk, x: other.x }, "not json", "{}", null]) {
    await assert.rejects(importReceiptKey(bad), TypeError);
  }
});

test("a tampered payload or signature does not verify", async () => {
  const key = await generateReceiptKey();
  const jws = await signReceipt(subject, key, { now: MILAN_NOW });
  const [header, payload, signature] = parts(jws);
  const at = { now: MILAN_NOW };
  const forged = { ...decode(payload), measurements: { measurement: "00".repeat(48) } };
  await assert.rejects(verifyReceipt(`${header}.${b64url(forged)}.${signature}`, key.publicJwk, at), { code: "bad_signature" });
  const flipped = Buffer.from(signature, "base64url");
  flipped[10] ^= 1;
  await assert.rejects(verifyReceipt(`${header}.${payload}.${flipped.toString("base64url")}`, key.publicJwk, at), { code: "bad_signature" });
  await assert.rejects(verifyReceipt(`${header}.${payload}.${Buffer.alloc(64).toString("base64url")}`, key.publicJwk, at), { code: "bad_signature" });
  await assert.rejects(verifyReceipt(`${header}.${payload}.${signature.slice(0, -4)}`, key.publicJwk, at), { code: "bad_signature" });
  await assert.rejects(verifyReceipt(`${header}.${payload}.`, key.publicJwk, at), { code: "bad_signature" });
  // The header is signed too.
  await assert.rejects(verifyReceipt(`${b64url({ alg: "EdDSA", typ: RECEIPT_TYPE, kid: key.kid, extra: 1 })}.${payload}.${signature}`, key.publicJwk, at), { code: "bad_signature" });
  for (const text of ["", "a.b", "a.b.c.d", `${header}.${payload}.${signature}=`, `${header}.!!.${signature}`, `${b64url("[]")}.${payload}.${signature}`, 7, null]) {
    await assert.rejects(verifyReceipt(text, key.publicJwk, at), (error) => error instanceof ReceiptError && error.code === "malformed", String(text).slice(0, 30));
  }
});

test("a receipt that made a rejection look ok would not verify, and a rejection is signed as one", async () => {
  const key = await generateReceiptKey();
  const bad = vector("snp.json", "real-milan-tampered-measurement");
  const verdict = engine.verify(bad.request, bad.host);
  const jws = await signReceipt({ verdict, request: bad.request, verifiedAt: bad.host.now }, key, { now: MILAN_NOW });
  const payload = await verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW });
  assert.equal(payload.ok, false);
  assert.equal(payload.result, "attestation_rejected");
  assert.deepEqual(payload.checks, [["quote", "fail"]]);
  const [header, body, signature] = parts(jws);
  await assert.rejects(verifyReceipt(`${header}.${b64url({ ...decode(body), ok: true, result: "ok" })}.${signature}`, key.publicJwk, { now: MILAN_NOW }), { code: "bad_signature" });

  // An optional check that failed is in the receipt as "optional", not as a pass.
  const optional = vector("snp.json", "real-milan-tcb-below-minimum-optional");
  const optionalJws = await signReceipt({ verdict: engine.verify(optional.request, optional.host), request: optional.request, verifiedAt: optional.host.now }, key, { now: MILAN_NOW });
  const optionalPayload = await verifyReceipt(optionalJws, key.publicJwk, { now: MILAN_NOW });
  assert.equal(optionalPayload.ok, true);
  assert.ok(optionalPayload.checks.some(([name, outcome]) => name === "tcb" && outcome === "optional"));
});

test("alg none and every other algorithm are refused before any key is used", async () => {
  const key = await generateReceiptKey();
  const jws = await signReceipt(subject, key, { now: MILAN_NOW });
  const [, payload, signature] = parts(jws);
  const at = { now: MILAN_NOW };
  for (const alg of ["none", "None", "NONE", "HS256", "ES256", "RS256", "Ed25519", "eddsa", "", undefined, null, ["EdDSA"]]) {
    const header = b64url({ alg, typ: RECEIPT_TYPE, kid: key.kid });
    await assert.rejects(verifyReceipt(`${header}.${payload}.${signature}`, key.publicJwk, at), { code: "unsupported_algorithm" }, String(alg));
    await assert.rejects(verifyReceipt(`${header}.${payload}.`, key.publicJwk, at), { code: "unsupported_algorithm" }, String(alg));
  }
  // An HMAC "signature" keyed with the public key, the classic confusion, has the wrong algorithm.
  const { createHmac } = await import("node:crypto");
  const hsHeader = b64url({ alg: "HS256", typ: RECEIPT_TYPE, kid: key.kid });
  const mac = createHmac("sha256", Buffer.from(key.publicJwk.x, "base64url")).update(`${hsHeader}.${payload}`).digest("base64url");
  await assert.rejects(verifyReceipt(`${hsHeader}.${payload}.${mac}`, key.publicJwk, at), { code: "unsupported_algorithm" });
  // Another kind of token, a critical extension, or a key carried in the header: not a receipt.
  for (const header of [
    { alg: "EdDSA", typ: "JWT", kid: key.kid },
    { alg: "EdDSA", kid: key.kid },
    { alg: "EdDSA", typ: RECEIPT_TYPE, kid: key.kid, crit: ["b64"], b64: false },
    { alg: "EdDSA", typ: RECEIPT_TYPE },
  ]) {
    await assert.rejects(verifyReceipt(`${b64url(header)}.${payload}.${signature}`, key.publicJwk, at), { code: "malformed" });
  }
});

test("a receipt signed with another key fails, also when it brings its own key along", async () => {
  const key = await generateReceiptKey();
  const attacker = await generateReceiptKey();
  const at = { now: MILAN_NOW };
  const forged = await signReceipt(subject, attacker, { now: MILAN_NOW });
  await assert.rejects(verifyReceipt(forged, key.publicJwk, at), { code: "unknown_key" });
  await assert.rejects(verifyReceipt(forged, { keys: [key.publicJwk] }, at), { code: "unknown_key" });
  await assert.rejects(verifyReceipt(forged, { keys: [] }, at), { code: "unknown_key" });
  // Signed by the attacker but naming the router's key id.
  const lying = await signReceipt(subject, { privateKey: attacker.privateKey, kid: key.kid }, { now: MILAN_NOW });
  await assert.rejects(verifyReceipt(lying, key.publicJwk, at), { code: "bad_signature" });
  // The attacker's key inside the header is never read.
  const [, payload] = parts(forged);
  const header = b64url({ alg: "EdDSA", typ: RECEIPT_TYPE, kid: attacker.kid, jwk: attacker.publicJwk });
  const { sign } = await import("node:crypto");
  const signature = sign(null, Buffer.from(`${header}.${payload}`), (await import("node:crypto")).createPrivateKey({ key: attacker.privateJwk, format: "jwk" })).toString("base64url");
  await assert.rejects(verifyReceipt(`${header}.${payload}.${signature}`, key.publicJwk, at), { code: "unknown_key" });
  assert.equal((await verifyReceipt(`${header}.${payload}.${signature}`, attacker.publicJwk, at)).ok, true);
  // A key of another kind in the set is passed over, not tried.
  await assert.rejects(verifyReceipt(forged, { keys: [{ kty: "EC", crv: "P-256", x: "a", y: "b", kid: attacker.kid }] }, at), { code: "unknown_key" });
});

test("a receipt expires", async () => {
  const key = await generateReceiptKey();
  const jws = await signReceipt(subject, key, { now: MILAN_NOW });
  assert.equal((await verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW + 600 })).ok, true);
  await assert.rejects(verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW + 601 }), { code: "expired" });
  assert.equal((await verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW + 30, maxAgeSeconds: 30 })).ok, true);
  await assert.rejects(verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW + 31, maxAgeSeconds: 30 }), { code: "expired" });
  await assert.rejects(verifyReceipt(jws, key.publicJwk, { now: () => MILAN_NOW + 3600 }), { code: "expired" });
  assert.equal((await verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW + 86400, maxAgeSeconds: 86400 })).ok, true);
  // Dated ahead of the reader's clock by more than clocks differ.
  assert.equal((await verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW - 60 })).ok, true);
  await assert.rejects(verifyReceipt(jws, key.publicJwk, { now: MILAN_NOW - 61 }), { code: "not_yet_valid" });
  // Judged against this machine's clock by default: a receipt dated at the vectors' time is old.
  const old = await signReceipt(subject, key, { now: 1_600_000_000 });
  await assert.rejects(verifyReceipt(old, key.publicJwk), { code: "expired" });
  assert.equal((await verifyReceipt(await signReceipt(subject, key), key.publicJwk)).ok, true);
});

test("receipts end to end: asked for with the verdict, checked with the key from /v1/keys", async () => {
  const key = await generateReceiptKey();
  const vendors = fakeVendors();
  const clock = clockAt(MILAN_NOW);
  const router = createRouter({ engine, now: clock, collateral: createCollateralSource({ fetch: vendors.fetch, now: clock }), receipts: { ...key, issuer: "https://router.example" } });

  const keys = await call(router, "/v1/keys");
  assert.equal(keys.status, 200);
  assert.deepEqual(keys.body, { keys: [key.publicJwk] });
  assert.ok(!keys.raw.includes('"d"'));

  const answer = await call(router, "/v1/verify", { request: milan.request, receipt: true });
  assert.equal(answer.status, 200);
  assert.equal(answer.body.verdict.ok, true);
  const payload = await verifyReceipt(answer.body.receipt, keys.body, { now: MILAN_NOW, request: milan.request });
  assert.equal(payload.ok, true);
  assert.equal(payload.iss, "https://router.example");
  assert.equal(payload.verified_at, MILAN_NOW);
  assert.equal(payload.iat, MILAN_NOW);
  assert.equal(payload.trust_anchors, "production");
  assert.deepEqual(payload.checks, answer.body.verdict.checks.map((c) => [c.name, c.ok ? "pass" : c.optional ? "optional" : "fail"]));
  assert.deepEqual(payload.measurements, answer.body.verdict.measurements);
  // The hash is of the request as the caller sent it, without the certificates the router added.
  assert.equal(payload.request_sha256, sha256(canonicalJson(milan.request)));

  // No receipt unless asked.
  assert.equal((await call(router, "/v1/verify", { request: milan.request })).body.receipt, undefined);
  assert.equal((await call(router, "/v1/verify", { request: milan.request, receipt: false })).body.receipt, undefined);

  // A rejection is signed too, and says so.
  const tampered = vector("snp.json", "real-milan-tampered-measurement");
  const rejected = await call(router, "/v1/verify", { request: tampered.request, receipt: true });
  assert.equal(rejected.status, 200);
  const rejectedPayload = await verifyReceipt(rejected.body.receipt, keys.body, { now: MILAN_NOW });
  assert.equal(rejectedPayload.ok, false);
  assert.equal(rejectedPayload.result, "attestation_rejected");
  await assert.rejects(verifyReceipt(rejected.body.receipt, keys.body, { now: MILAN_NOW, request: milan.request }), { code: "request_mismatch" });

  // A verdict under an operator's own roots is marked in its receipt.
  const synthetic = vector("snp.json", "synthetic-milan-vcek");
  const custom = createRouter({ engine, now: () => synthetic.host.now, host: { anchors: synthetic.host.anchors }, receipts: key });
  const underCustom = await call(custom, "/v1/verify", { request: synthetic.request, receipt: true });
  const customPayload = await verifyReceipt(underCustom.body.receipt, key.publicJwk, { now: synthetic.host.now });
  assert.deepEqual([customPayload.ok, customPayload.trust_anchors, customPayload.iss], [true, "custom", "tee-attest-router"]);
});

test("a router without a key signs nothing and says so", async () => {
  const router = createRouter({ engine, now: clockAt(MILAN_NOW) });
  assert.deepEqual((await call(router, "/v1/keys")).body, { keys: [] });
  const refused = await call(router, "/v1/verify", { request: vector("snp.json", "real-milan-vcek").request, receipt: true });
  assert.equal(refused.status, 400);
  assert.equal(refused.body.error.code, "unsupported_request");
  assert.equal(router.stats().verdicts.ok, 0);
  const wrongType = await call(router, "/v1/verify", { request: milan.request, receipt: "yes" });
  assert.equal(wrongType.status, 400);
});

test("the verified workload digest is in the receipt, and one that was not verified is not", async () => {
  const key = await generateReceiptKey();
  const receiptFor = async (name) => {
    const { request, host } = vector("workload.json", name);
    const { now, ...fixed } = host;
    const router = createRouter({ engine, host: fixed, now: () => now, receipts: key });
    const answer = await call(router, "/v1/verify", { request, receipt: true });
    assert.equal(answer.status, 200, name);
    return verifyReceipt(answer.body.receipt, key.publicJwk, { now, request });
  };
  const good = await receiptFor("browser-tee-snp");
  assert.deepEqual([good.ok, good.provider, good.binding, good.workload_digest], [true, "browser-tee", "workload/v1", vector("workload.json", "browser-tee-snp").expect.workload_digest]);
  for (const [name, result] of [["browser-tee-tampered-layer", "workload_digest_mismatch"], ["browser-tee-observed-digest-missing", "workload_digest_missing"], ["browser-tee-snp-tampered-report", "attestation_rejected"], ["browser-tee-measurement-changed", "measurements_changed"]]) {
    const bad = await receiptFor(name);
    assert.deepEqual([bad.ok, bad.result, bad.workload_digest], [false, result, null], name);
  }
});

test("only a passing VLEK receipt carries the signed CSP ID, separately from the image pins", async () => {
  const key = await generateReceiptKey();
  for (const name of ["browser-tee-aws-vlek", "browser-tee-aws-vlek-firmware-only", "browser-tee-aws-nsm", "browser-tee-snp"]) {
    const { request, host: { now, ...host } } = vector("workload.json", name);
    const router = createRouter({ engine, host, now: () => now, receipts: key });
    const { body } = await call(router, "/v1/verify", { request, receipt: true });
    const payload = await verifyReceipt(body.receipt, key.publicJwk, { now, request });
    assert.equal(payload.ok, name !== "browser-tee-aws-vlek-firmware-only", name);
    assert.equal(payload.csp_id, name === "browser-tee-aws-vlek" ? "synthetic-csp" : undefined, name);
    assert.equal(payload.measurements.csp_id, undefined, name);
  }
});

test("an unverified or guest-supplied CSP ID never becomes a signed placement claim", async () => {
  const key = await generateReceiptKey();
  const { request, host } = vector("workload.json", "browser-tee-aws-vlek");
  assert.equal(engine.inspect(request, host).summary.csp_id, undefined);
  request.evidence.snp.csp_id = "claimed-by-guest";
  const { now, ...fixed } = host;
  const router = createRouter({ engine, host: fixed, now: () => now, receipts: key });
  const { body } = await call(router, "/v1/verify", { request, receipt: true });
  const payload = await verifyReceipt(body.receipt, key.publicJwk, { now, request });
  assert.equal(payload.result, "evidence_malformed");
  assert.equal(payload.csp_id, undefined);
});

test("/v1/providers lists browser-tee", async () => {
  const router = createRouter({ engine });
  const { providers } = (await call(router, "/v1/providers")).body;
  assert.deepEqual(providers.find((provider) => provider.id === "browser-tee")?.bindings, ["workload/v1"]);
});
