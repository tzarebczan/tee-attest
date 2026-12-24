// GET takes an address from a caller. Match the original spelling before URL parsing
// can remove a default port, credentials, a fragment or dot segments.
import { fromBase64, text } from "./bytes.js";

const SPL = /^(?:0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])$/;
const UPDATE = /^(?:standard|early)$/i;
const AMD = { fmcSPL: SPL, blSPL: SPL, teeSPL: SPL, snpSPL: SPL, ucodeSPL: SPL };
const PCK = {
  qeid: /^[\da-f]{1,128}$/i,
  encrypted_ppid: /^[\da-f]{1,1024}$/i,
  cpusvn: /^[\da-f]{32}$/i,
  pcesvn: /^[\da-f]{4}$/i,
  pceid: /^[\da-f]{4}$/i,
};

const AMD_CERT = { ttl: 86400, stale: 7 * 86400 };
const amdShared = (leaf) => (leaf === "crl" ? { format: "der", ttl: 300, stale: 3600 } : { ...AMD_CERT, format: "pem" });

const routes = [
  {
    host: "kdsintf.amd.com",
    path: /^\/vcek\/v1\/(Milan|Genoa|Bergamo|Siena|Turin)\/([a-fA-F0-9]{16,128}|cert_chain|crl)$/,
    policy: ([, product, leaf]) => {
      if (leaf === "crl" || leaf === "cert_chain") return amdShared(leaf);
      return { ...AMD_CERT, format: "der", query: AMD, requireAny: true, path: `/vcek/v1/${product}/${leaf.toLowerCase()}` };
    },
  },
  {
    // AMD publishes a VLEK's chain and CRL, never the VLEK itself: that comes with the evidence.
    host: "kdsintf.amd.com",
    path: /^\/vlek\/v1\/(?:Milan|Genoa|Bergamo|Siena|Turin)\/(cert_chain|crl)$/,
    policy: ([, leaf]) => amdShared(leaf),
  },
  {
    host: "api.trustedservices.intel.com",
    path: /^\/(?:sgx|tdx)\/certification\/v4\/tcb$/,
    policy: () => ({
      format: "tcbInfo",
      query: { fmspc: /^[\da-f]{12}$/i, update: UPDATE },
      required: "fmspc",
      issuers: ["tcb-info-issuer-chain", "sgx-tcb-info-issuer-chain"],
    }),
  },
  {
    host: "api.trustedservices.intel.com",
    path: /^\/(?:sgx|tdx)\/certification\/v4\/(?:qe|tdqe)\/identity$/,
    policy: () => ({ format: "enclaveIdentity", query: { update: UPDATE }, issuers: ["sgx-enclave-identity-issuer-chain"] }),
  },
  {
    host: "api.trustedservices.intel.com",
    path: /^\/sgx\/certification\/v4\/pckcrl$/,
    policy: (_, params) => ({
      format: params.get("encoding")?.toLowerCase() === "der" ? "der" : "crl",
      query: { ca: /^(?:processor|platform)$/i, encoding: /^(?:der|pem)$/i },
      required: "ca",
      issuers: ["sgx-pck-crl-issuer-chain"],
    }),
  },
  {
    host: "api.trustedservices.intel.com",
    path: /^\/sgx\/certification\/v4\/pckcert$/,
    policy: () => ({ format: "certificate", query: PCK, requireAny: true, issuers: ["sgx-pck-certificate-issuer-chain"] }),
  },
  {
    host: "certificates.trustedservices.intel.com",
    path: /^\/(?:IntelSGXRootCA\.(?:crl|der|pem|cer)|Intel_SGX_(?:Provisioning_Certification_RootCA|Attestation_RootCA)\.(?:pem|cer)|IntelSGXPCK(?:Platform|Processor)CA\.(?:pem|cer|der|crl))$/,
    policy: ([path]) => ({ format: path.endsWith(".der") ? "der" : path.endsWith(".crl") ? "crlOrDer" : "certificate" }),
  },
];

export function rawTarget(value) {
  if (typeof value !== "string" || value.length > 2048 || value.includes("..")) return;
  const parts = /^https:\/\/([a-z.]+)(\/[a-zA-Z0-9_./]+)(?:\?([a-zA-Z0-9_]+=[a-zA-Z0-9]+(?:&[a-zA-Z0-9_]+=[a-zA-Z0-9]+)*))?$/.exec(value);
  if (!parts) return;
  const [, host, path, search] = parts;
  for (const route of routes) {
    if (host !== route.host) continue;
    const match = route.path.exec(path);
    if (!match) continue;
    const params = new URLSearchParams(search);
    const policy = route.policy(match, params);
    const rules = policy.query ?? {};
    const url = new URL(`https://${host}${policy.path ?? path}`);
    for (const name of Object.keys(rules)) {
      const param = params.get(name);
      if (param === null) continue;
      if (!rules[name].test(param)) return;
      // PCS accepts either hex case. Keep the same lowercase spelling as AMD chip IDs.
      const hex = name === "fmspc" || Object.hasOwn(PCK, name);
      url.searchParams.set(name, hex ? param.toLowerCase() : param);
    }
    // An unknown or repeated key leaves more input pairs than canonical pairs.
    if (params.size !== url.searchParams.size) return;
    if (policy.requireAny && !params.size) return;
    if (policy.required && !params.has(policy.required)) return;
    const { format, issuers, ttl = 3600, stale = 86400 } = policy;
    return { url, format, issuers, ttl, stale };
  }
}

const SAFE_TYPE = /^(?:application\/(?:json|octet-stream|pkix-cert|pkix-crl|x-pem-file|pem-certificate-chain|x-x509-ca-cert|x-x509-user-cert|x-pkcs7-crl)|text\/plain)(?:\s*;\s*charset=(?:"?(?:utf-8|us-ascii)"?))?$/i;

export function rawContentType(value, format) {
  if (value && SAFE_TYPE.test(value)) return value;
  return format === "tcbInfo" || format === "enclaveIdentity" ? "application/json" : "application/octet-stream";
}

// Check framing, including the outer SEQUENCE length. Clients still verify signatures.
function der(bytes) {
  if (bytes.length < 64 || bytes[0] !== 0x30) return false;
  if (bytes[1] < 128) return bytes[1] === bytes.length - 2;
  const count = bytes[1] - 128;
  if (count < 1 || count > 3 || !bytes[2]) return false;
  let length = 0;
  for (let i = 0; i < count; i++) length = length * 256 + bytes[2 + i];
  return length >= 128 && length === bytes.length - 2 - count;
}

export function plausibleBinary(bytes, format) {
  if (format === "der" || bytes[0] === 0x30) return format !== "pem" && format !== "crl" && der(bytes);
  const label = format === "crl" || format === "crlOrDer" ? "X509 CRL" : "CERTIFICATE";
  const start = `-----BEGIN ${label}-----`;
  const end = `-----END ${label}-----`;
  const pem = text(bytes).trim();
  if (!pem.startsWith(start) || !pem.endsWith(end)) return false;
  return pem.slice(0, -end.length).split(end).every((part) => {
    const block = part.trimStart();
    return block.startsWith(start) && der(fromBase64(block.slice(start.length)));
  });
}
