// Node-only pieces: observe a host's TLS key, pin a fetch to it, keep pins in a file.
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { addAbortSignal } from "node:stream";
import tls from "node:tls";
import { TeeError } from "./errors.js";
export const spkiSha256 = (spkiDer) => createHash("sha256").update(spkiDer).digest("hex");
/** SHA-256 of the SPKI a host presents on port 443. */
export function tlsSpki(host, port = 443, signal) {
    return new Promise((resolve, reject) => {
        const socket = tls.connect(port, host, { servername: host }, () => {
            const certificate = socket.getPeerX509Certificate();
            socket.end();
            if (!certificate)
                reject(new TeeError("verifier_unavailable", `no certificate from ${host}`, { retryable: true }));
            else
                resolve(spkiSha256(certificate.publicKey.export({ type: "spki", format: "der" })));
        });
        if (signal)
            addAbortSignal(signal, socket);
        socket.setTimeout(15_000, () => socket.destroy(new Error("timed out")));
        socket.on("error", (error) => reject(new TeeError("verifier_unavailable", `${host}: ${error.message}`, { retryable: true, cause: error })));
    });
}
/** A fetch whose TLS handshakes only complete with the given SPKI sha256. Needs `undici`. */
export async function pinnedFetchFactory() {
    const { Agent, fetch } = await import("undici");
    return (spki) => {
        const dispatcher = new Agent({
            connect: {
                checkServerIdentity: (_host, certificate) => {
                    const seen = spkiSha256(new X509Certificate(certificate.raw).publicKey.export({ type: "spki", format: "der" }));
                    return seen === spki ? undefined : new Error("TLS_PIN_MISMATCH: the key is not the one bound in the gateway's attestation");
                },
            },
        });
        return ((input, init) => {
            // Pinning only means something over TLS, and only to the host we checked: no plain HTTP, no redirects.
            if (new URL(String(input)).protocol !== "https:")
                throw new TeeError("unsupported_request", "the pinned wire only sends over https");
            return fetch(input, { ...init, redirect: "error", dispatcher });
        });
    };
}
/** Pins in a JSON file (snake_case fields, as SPEC §6 and the other languages write them). A corrupt file is an error, never "no pins". Writes are atomic. */
export function filePins(path) {
    const fromStored = (p) => ({
        mrTd: p.mr_td ?? p.mrTd ?? "",
        composeHash: p.compose_hash ?? p.composeHash ?? "",
        osImageHash: p.os_image_hash ?? p.osImageHash ?? "",
        pinnedAt: p.pinned_at ?? p.pinnedAt ?? "",
    });
    const toStored = (p) => ({ mr_td: p.mrTd, compose_hash: p.composeHash, os_image_hash: p.osImageHash, pinned_at: p.pinnedAt });
    const load = () => {
        if (!existsSync(path))
            return {};
        try {
            const value = JSON.parse(readFileSync(path, "utf8"));
            if (typeof value !== "object" || value === null || Array.isArray(value))
                throw new Error("not an object");
            return value;
        }
        catch (error) {
            throw new Error(`pin file ${path} is malformed (${error.message}); fix or remove it deliberately`);
        }
    };
    return {
        get: async (key) => load()[key]?.map(fromStored),
        set: async (key, list) => {
            const all = load();
            all[key] = list.map(toStored);
            mkdirSync(dirname(path), { recursive: true });
            // A uniquely named sibling, then an atomic rename: never the target itself, never shared.
            const temp = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
            writeFileSync(temp, `${JSON.stringify(all, null, 2)}\n`, { flag: "wx" });
            renameSync(temp, path);
        },
    };
}
//# sourceMappingURL=node.js.map