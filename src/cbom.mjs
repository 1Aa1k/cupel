import { randomUUID } from "node:crypto";
import { VERSION } from "./version.mjs";
import { classifyAlgorithm } from "./scan.mjs";

/** CycloneDX 1.6 cryptographic-asset BOM. https://cyclonedx.org/docs/1.6/json/ */
const PRIMITIVE_BY_ID = {
  "rsa-encryption": "pke", "rsa-signature": "signature", ecdsa: "signature", eddsa: "signature", dsa: "signature",
  "key-exchange": "key-agree", hmac: "mac", "jwt-hs": "mac", pbkdf2: "kdf", hkdf: "kdf", kdf: "kdf", hash: "hash",
  chacha: "stream-cipher", "legacy-symmetric": "block-cipher", aes: "block-cipher", rsa: "other", "ec-curve": "other",
};
const FUNCTIONS_BY_CATEGORY = {
  hash: ["digest"], signature: ["sign", "verify"], encryption: ["encrypt", "decrypt"], "key-exchange": ["keyderive"],
  "key-derivation": ["keyderive"], "key-generation": ["keygen"], "key-import": ["other"], unknown: ["unknown"],
};
const CURVES = {
  es256: "P-256", es384: "P-384", es512: "P-521", es256k: "secp256k1", prime256v1: "P-256", secp256r1: "P-256", secp384r1: "P-384",
  secp521r1: "P-521", secp256k1: "secp256k1", "p-256": "P-256", "p-384": "P-384", "p-521": "P-521", ed25519: "Ed25519",
  ed448: "Ed448", x25519: "X25519", x448: "X448", eddsa: "Ed25519",
};
/** NIST PQC security categories (FIPS 203/204 parameter sets) and the AES/SHA reference points. */
const NIST_LEVEL = { "ml-kem-512": 1, "ml-kem-768": 3, "ml-kem-1024": 5, "ml-dsa-44": 2, "ml-dsa-65": 3, "ml-dsa-87": 5, sha256: 2, "sha3-256": 2, sha384: 4, "sha3-384": 4 };

const MODE_RE = /(gcm|cbc|ecb|ccm|cfb|ofb|ctr)/;
const BITS_RE = /(?:^|[-_])(128|192|256)(?![0-9])/;

function primitiveOf(row, algorithm) {
  if (row?.id === "pqc") return /kem|kyber/.test(algorithm) ? "kem" : "signature";
  if (row?.id === "aes" || row?.id === "chacha") return /gcm|ccm|poly1305/.test(algorithm) ? "ae" : PRIMITIVE_BY_ID[row.id];
  if (row?.id === "legacy-symmetric" && /rc4/.test(algorithm)) return "stream-cipher";
  return PRIMITIVE_BY_ID[row?.id] ?? "unknown";
}

function displayName(row, algorithm) {
  const sha = /^sha(\d+)$/.exec(algorithm);
  if (row?.id === "hash" && sha) return `SHA-${sha[1]}`;
  return algorithm.toUpperCase();
}

function paddingOf(algorithm) {
  if (/oaep/.test(algorithm)) return "oaep";
  return /^(rs\d+|rsa-sha\d+|rsassa-pkcs1.*)$/.test(algorithm) ? "pkcs1v15" : null;
}

/** algorithmProperties for one algorithm; optional keys are set only where the name states them. */
function algorithmProperties(row, algorithm, categories) {
  const p = { primitive: primitiveOf(row, algorithm) };
  const bits = BITS_RE.exec(algorithm)?.[1] ?? (row?.id === "hash" ? /(\d{3})$/.exec(algorithm)?.[1] : null) ?? /(?:-|^rsa-?)(\d{3,5}|\d+)$/.exec(algorithm)?.[1];
  if (bits && (row?.id !== "ec-curve")) p.parameterSetIdentifier = bits;
  if (CURVES[algorithm]) p.curve = CURVES[algorithm];
  const mode = MODE_RE.exec(algorithm)?.[1];
  if (mode && row?.id === "aes") p.mode = mode;
  const padding = paddingOf(algorithm);
  if (padding) p.padding = padding;
  p.cryptoFunctions = [...new Set([...categories].flatMap((c) => (row?.id === "hmac" ? ["tag"] : FUNCTIONS_BY_CATEGORY[c] ?? ["unknown"])))];
  if ((row?.id === "aes" || row?.id === "chacha") && bits) p.classicalSecurityLevel = Number(bits);
  const level = NIST_LEVEL[algorithm] ?? (row?.id === "aes" ? { 128: 1, 192: 3, 256: 5 }[bits] : row?.family === "public-key" && row?.id !== "pqc" ? 0 : undefined);
  if (level !== undefined) p.nistQuantumSecurityLevel = level;
  return p;
}

function componentFor(algorithm, group) {
  const row = classifyAlgorithm(algorithm);
  const ref = `crypto/algorithm/${algorithm}`;
  return {
    type: "cryptographic-asset",
    "bom-ref": ref,
    name: displayName(row, algorithm),
    cryptoProperties: { assetType: "algorithm", algorithmProperties: algorithmProperties(row, algorithm, new Set(group.map((f) => f.category))) },
    evidence: { occurrences: group.map((f) => ({ location: f.file, line: f.line, symbol: f.primitive })) },
    properties: [
      { name: "cupel:quantum", value: group[0].quantum },
      { name: "cupel:family", value: group[0].family },
    ],
  };
}

/** One component per unique algorithm literal; `dynamic` and `n/a` call sites have no algorithm to list and are counted in metadata. */
export function toCbom(report, { uuid = randomUUID(), now = new Date() } = {}) {
  const groups = new Map();
  let unresolved = 0;
  for (const f of report.findings) {
    if (f.algorithm === "dynamic" || f.algorithm === "n/a") {
      unresolved += 1;
      continue;
    }
    if (!groups.has(f.algorithm)) groups.set(f.algorithm, []);
    groups.get(f.algorithm).push(f);
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${uuid}`,
    version: 1,
    metadata: {
      timestamp: now.toISOString(),
      tools: { components: [{ type: "application", name: "cupel", version: VERSION, publisher: "SproulTech" }] },
      properties: [{ name: "cupel:unresolvedCallSites", value: String(unresolved) }],
    },
    components: [...groups].sort(([a], [b]) => a.localeCompare(b)).map(([alg, group]) => componentFor(alg, group)),
  };
}
