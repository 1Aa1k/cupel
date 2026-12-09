/**
 * Quantum-safety labels. Labels are assigned from the ALGORITHM NAME alone (the scanner does not
 * see key sizes, curves or parameters unless they sit in the name), so treat them as triage.
 *
 * Statuses:
 *   vulnerable  broken by a large quantum computer (Shor): RSA, DSA, ECDSA, EdDSA, DH, ECDH, X25519 ...
 *   safe        NIST PQC schemes, SHA-2/SHA-3/BLAKE with >= 256-bit output, AES-192/256, ChaCha20,
 *               HMAC-SHA2, password/key derivation (scrypt, argon2, bcrypt, pbkdf2, hkdf)
 *   weakened    still usable but with a reduced margin under Grover: AES-128, 224-bit digests, RIPEMD-160
 *   weak        classically broken or deprecated regardless of quantum: MD4, MD5, SHA-1, DES/3DES, RC4, Blowfish
 *   unknown     algorithm is dynamic, not a literal, or not in the table
 *
 * Public-key dates: NIST IR 8547, "Transition to Post-Quantum Cryptography Standards"
 * (https://csrc.nist.gov/pubs/ir/8547/final): quantum-vulnerable public-key algorithms (RSA, ECDSA,
 * EdDSA, DH, ECDH ...) are DEPRECATED after 2030 and DISALLOWED after 2035.
 */
export const QUANTUM_STATUSES = Object.freeze(["vulnerable", "weakened", "weak", "safe", "unknown"]);

/** ALGORITHM_TABLE row id -> status, or the name of a rule that reads the algorithm string. */
export const QUANTUM_BY_ID = Object.freeze({
  "rsa-encryption": "vulnerable",
  "rsa-signature": "vulnerable",
  rsa: "vulnerable",
  ecdsa: "vulnerable",
  eddsa: "vulnerable",
  dsa: "vulnerable",
  "key-exchange": "vulnerable",
  "ec-curve": "vulnerable",
  pqc: "safe",
  aes: "key-bits",
  chacha: "safe",
  "legacy-symmetric": "legacy",
  hmac: "digest",
  hash: "digest",
  "jwt-hs": "safe",
  pbkdf2: "safe",
  hkdf: "safe",
  kdf: "safe",
});

const SHA2_RE = /^sha(224|256|384|512)[/-]?(224|256)?$/;
const SHA3_RE = /^sha3-?(\d+)$/;
const KEY_BITS_RE = /(?:^|[-_])(128|192|256)(?![0-9])/;
const WEAK_LEGACY_RE = /^(?:3?des|des3|des-|rc4|bf-|blowfish)/i;

function digestStatus(algorithm) {
  const a = algorithm.toLowerCase().replace(/-/g, "");
  if (/^(md4|md5|sha1)$/.test(a)) return "weak";
  if (a === "ripemd160") return "weakened";
  if (/^blake2[bs]\d*$/.test(a)) return "safe";
  const sha2 = SHA2_RE.exec(a);
  if (sha2) return Number(sha2[2] ?? sha2[1]) >= 256 ? "safe" : "weakened";
  const sha3 = SHA3_RE.exec(algorithm.toLowerCase());
  if (sha3) return Number(sha3[1]) >= 256 ? "safe" : "weakened";
  return "unknown";
}

/** AES-192 counts as safe (NIST PQC security category 3); only 128-bit keys are marked weakened. */
function keyBitsStatus(algorithm) {
  const m = KEY_BITS_RE.exec(algorithm);
  if (!m) return "unknown";
  return m[1] === "128" ? "weakened" : "safe";
}

function legacyStatus(algorithm) {
  if (WEAK_LEGACY_RE.test(algorithm)) return "weak";
  if (/^sm4/i.test(algorithm)) return "weakened";
  return keyBitsStatus(algorithm);
}

const RULES = { digest: digestStatus, "key-bits": keyBitsStatus, legacy: legacyStatus };

/** Status for a classified algorithm. `row` is the ALGORITHM_TABLE row (or null); pure. */
export function quantumOf(row, algorithm) {
  if (!row || algorithm === "dynamic" || algorithm === "n/a") return "unknown";
  const rule = QUANTUM_BY_ID[row.id];
  if (!rule) return "unknown";
  return RULES[rule] ? RULES[rule](String(algorithm)) : rule;
}
