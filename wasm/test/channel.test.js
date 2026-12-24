// The channel/v1 binding end to end over real TLS 1.3 (UNIVERSAL §6).
//
// An "enclave" serves attestation evidence over TLS. For each connection it binds the evidence
// to that connection's exporter and the client's nonce. The client computes the exporter of its
// own end and asks the engine. A relay in the middle that terminates TLS and forwards genuine
// evidence is caught, because its two connections have two different exporters.

import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { after, test } from "node:test";
import * as tls from "node:tls";
import { amdAuthorities, certificate, channelV1, hex, name, pem, snpReportBody, snpSign, spkiSha256, tcbBytes, vcekCertificate } from "../../js/e2e/synthetic.ts";
import { CHANNEL_BINDING_LABEL, CHANNEL_BINDING_LENGTH, Engine } from "../js/index.js";

const engine = await Engine.load();
const now = Math.floor(Date.now() / 1000);
const validity = { notBefore: now - 3600, notAfter: now + 86400 };

// The enclave's hardware identity: a throwaway AMD-shaped chain. The verifier's host pins its
// root, as a test deployment would; the verdict says so (trust_anchors "custom").
const amd = amdAuthorities("Genoa", validity);
const tcb = { bootloader: 9, tee: 0, snp: 23, microcode: 72 };
const chip = new Uint8Array(64).fill(0x3b);
const vcek = vcekCertificate(amd.ask, "Genoa", tcb, chip, validity);
const host = { anchors: { amd_ark_spki_sha256: [spkiSha256(amd.ark.publicKey)] } };
const attest = (reportData) => ({ snp: { report: hex(snpSign(snpReportBody({ version: 3, reportData, tcb: tcbBytes("Genoa", tcb), chipId: chip, cpuid: [0x19, 0x11, 2] }), vcek.key)), certs: [pem(vcek.der), pem(amd.ask.der), pem(amd.ark.der)] } });

function tlsIdentity(commonName) {
  const keys = generateKeyPairSync("ec", { namedCurve: "P-384" });
  const subject = name([["CN", commonName]]);
  return { key: keys.privateKey.export({ type: "pkcs8", format: "pem" }), cert: pem(certificate({ serial: 1, issuer: { key: keys.privateKey, kind: "ecdsa-sha384", name: subject }, subject, publicKey: keys.publicKey, ...validity })) };
}
const exporterOf = (socket) => new Uint8Array(socket.exportKeyingMaterial(CHANNEL_BINDING_LENGTH, CHANNEL_BINDING_LABEL, Buffer.alloc(0)));
const servers = [];
after(() => servers.forEach((server) => server.close()));
const listen = (server) => new Promise((resolve) => server.listen(0, "127.0.0.1", () => (servers.push(server), resolve(server.address().port))));

/** One request line in (the nonce as hex), one JSON line out (the evidence). */
function exchange(socket, line) {
  return new Promise((resolve, reject) => {
    let buffer = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      buffer += chunk;
      const end = buffer.indexOf("\n");
      if (end >= 0) resolve(buffer.slice(0, end));
    });
    socket.on("error", reject);
    socket.write(`${line}\n`);
  });
}

// The enclave: binds each answer to the TLS connection it is sent on.
const enclavePort = await listen(
  tls.createServer({ ...tlsIdentity("enclave.example"), minVersion: "TLSv1.3" }, (socket) => {
    socket.on("error", () => {});
    let buffer = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      buffer += chunk;
      const end = buffer.indexOf("\n");
      if (end < 0) return;
      const nonce = new Uint8Array(Buffer.from(buffer.slice(0, end), "hex"));
      socket.end(`${JSON.stringify(attest(channelV1(exporterOf(socket), nonce)))}\n`);
    });
  }),
);

// The relay: terminates the client's TLS with its own certificate, opens its own TLS connection
// to the enclave and forwards both directions unchanged.
const relayPort = await listen(
  tls.createServer({ ...tlsIdentity("enclave.example"), minVersion: "TLSv1.3" }, (client) => {
    client.on("error", () => {});
    const upstream = tls.connect({ port: enclavePort, host: "127.0.0.1", rejectUnauthorized: false, minVersion: "TLSv1.3" });
    upstream.on("error", () => client.destroy());
    client.pipe(upstream);
    upstream.pipe(client);
  }),
);

async function verifyOver(port) {
  const socket = tls.connect({ port, host: "127.0.0.1", rejectUnauthorized: false, minVersion: "TLSv1.3" });
  await new Promise((resolve, reject) => socket.once("secureConnect", resolve).once("error", reject));
  assert.equal(socket.getProtocol(), "TLSv1.3");
  const nonce = randomBytes(32);
  const tlsExporter = exporterOf(socket);
  const evidence = JSON.parse(await exchange(socket, nonce.toString("hex")));
  socket.destroy();
  return engine.verify({ provider: "sandbox", evidence, expect: { tls_exporter: hex(tlsExporter), nonce: nonce.toString("hex") }, policy: { measurements: "any" } }, host);
}

const outcomes = (verdict) => Object.fromEntries(verdict.checks.map((check) => [check.name, check.ok]));

test("evidence bound to the caller's own TLS 1.3 connection verifies", async () => {
  const verdict = await verifyOver(enclavePort);
  assert.equal(verdict.ok, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.binding, "channel/v1");
  assert.equal(verdict.trust_anchors, "custom");
  assert.deepEqual(outcomes(verdict), { quote: true, tcb: true, "no-debug": true, "guest-policy": true, "channel-binding": true, nonce: true, measurements: true });
});

test("the same genuine evidence relayed through a machine in the middle is rejected", async () => {
  const verdict = await verifyOver(relayPort);
  assert.equal(verdict.ok, false);
  assert.equal(verdict.result, "attestation_rejected");
  // The hardware evidence is real and fresh; only the channel gives the relay away.
  assert.deepEqual(outcomes(verdict), { quote: true, tcb: true, "no-debug": true, "guest-policy": true, "channel-binding": false, nonce: false, measurements: true });
});

test("every connection has its own exporter, and both ends compute the same one", async () => {
  const seen = new Set();
  for (let i = 0; i < 3; i++) {
    const socket = tls.connect({ port: enclavePort, host: "127.0.0.1", rejectUnauthorized: false, minVersion: "TLSv1.3" });
    await new Promise((resolve, reject) => socket.once("secureConnect", resolve).once("error", reject));
    seen.add(hex(exporterOf(socket)));
    socket.destroy();
  }
  assert.equal(seen.size, 3);
});

test("evidence from an earlier connection replayed on a new one is rejected", async () => {
  const first = tls.connect({ port: enclavePort, host: "127.0.0.1", rejectUnauthorized: false, minVersion: "TLSv1.3" });
  await new Promise((resolve, reject) => first.once("secureConnect", resolve).once("error", reject));
  const nonce = randomBytes(32);
  const evidence = JSON.parse(await exchange(first, nonce.toString("hex")));
  first.destroy();
  const second = tls.connect({ port: enclavePort, host: "127.0.0.1", rejectUnauthorized: false, minVersion: "TLSv1.3" });
  await new Promise((resolve, reject) => second.once("secureConnect", resolve).once("error", reject));
  const verdict = engine.verify({ provider: "sandbox", evidence, expect: { tls_exporter: hex(exporterOf(second)), nonce: nonce.toString("hex") }, policy: { measurements: "any" } }, host);
  second.destroy();
  assert.equal(verdict.ok, false);
  assert.equal(outcomes(verdict)["channel-binding"], false);
});
