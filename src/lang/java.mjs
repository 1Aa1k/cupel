/**
 * Java rules. Names checked against the Java Security Standard Algorithm Names (JDK 21/25),
 * BouncyCastle-style factories use the same getInstance shape. Only string-literal algorithm
 * names are resolved; `getInstance(name)` with a variable reads dynamic.
 */
import { JWT_ALG, classifyAlgorithm } from "../table.mjs";
import { firstLiteral, scanRules } from "./engine.mjs";

export const JAVA_EXTENSIONS = [".java"];

const PK = { family: "public-key" };
const SIG = { ...PK, category: "signature" };
const HASH = { family: "hash", category: "hash", hashScope: true };
const KDF = { family: "kdf", category: "key-derivation", hashScope: true };
const B = String.raw`(?<![\w])`;
const rule = (name, re, extra, pick) => ({ name, re: new RegExp(re, "g"), args: true, ...extra, pick });

/** `SHA-256withRSA` -> sha-256 + rsa; `SHA256withECDSA`; `Ed25519`; `RSASSA-PSS`; `HmacSHA256`. */
function pickSignature(_m, args) {
  const lit = firstLiteral(args);
  if (!lit) return null;
  const hit = /^(.*?)with(.+)$/i.exec(lit);
  if (!hit) return lit;
  const key = /ecdsa/i.test(hit[2]) ? "ecdsa" : /rsa/i.test(hit[2]) ? (/pss/i.test(lit) ? "rsa-pss" : "rsa") : hit[2].toLowerCase();
  return { algorithm: key, primitive: "Signature.getInstance" };
}

/** `AES/GCM/NoPadding`, `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, `ChaCha20-Poly1305`. */
function pickCipher(_m, args) {
  const lit = firstLiteral(args);
  if (!lit) return null;
  const [alg, mode, pad] = lit.split("/");
  const a = alg.toLowerCase().replace(/^desede$/, "3des").replace(/^tripledes$/, "3des");
  if (a === "rsa") return { algorithm: /oaep/i.test(pad ?? "") ? "rsa-oaep" : "rsa", family: "public-key", category: "encryption" };
  if (a.startsWith("aes") && mode) return `${a}-${mode.toLowerCase()}`;
  return classifyAlgorithm(a) ? a : lit;
}

/** `HmacSHA256` -> sha-256, `HmacMD5` -> md5, `PBEWithHmacSHA256AndAES_128` handled by the SecretKeyFactory rule. */
function pickMac(_m, args) {
  const lit = firstLiteral(args);
  if (!lit) return null;
  const hash = /^(?:Hmac|PBEWithHmac)(.+?)(?:And.*)?$/i.exec(lit)?.[1];
  return hash ? hash.replace(/^SHA(\d)/i, "sha-$1").replace(/^SHA3(\d)/i, "sha3-$1").toLowerCase() : lit;
}

const FACTORY = (cls, extra, pick) => rule(`${cls}.getInstance`, String.raw`${B}${cls}\.getInstance\s*\(`, extra, pick);
const asLiteral = (_m, a) => firstLiteral(a);
/** KeyAgreement "DH", "ECDH", "X25519", "XDH"; KeyPairGenerator "RSA", "EC", "Ed25519", "ML-KEM"... */
const pickKey = (_m, a) => firstLiteral(a);

/** SecretKeyFactory is a KDF for PBKDF2/PBE names and a plain key factory for others (DES, DESede). */
function pickSecretKeyFactory(_m, args) {
  const lit = firstLiteral(args);
  if (!lit) return null;
  if (/^PBKDF2/i.test(lit)) return { algorithm: lit.replace(/^PBKDF2WithHmac/i, "").replace(/^SHA(\d)/i, "sha-$1").toLowerCase() || "pbkdf2", family: "kdf", category: "key-derivation" };
  if (/^PBE/i.test(lit)) return { algorithm: "pbkdf2", family: "kdf", category: "key-derivation" };
  return { algorithm: lit.toLowerCase().replace(/^desede$/, "3des"), family: "symmetric", category: "encryption" };
}

const JCA_RULES = [
  FACTORY("MessageDigest", { ...HASH }, asLiteral),
  FACTORY("Mac", { ...HASH }, pickMac),
  FACTORY("Signature", { ...SIG }, pickSignature),
  FACTORY("Cipher", { family: "symmetric", category: "encryption" }, pickCipher),
  FACTORY("KeyPairGenerator", { ...PK, category: "key-generation" }, pickKey),
  FACTORY("KeyAgreement", { ...PK, category: "key-exchange" }, pickKey),
  FACTORY("KEM", { ...PK, category: "key-exchange" }, pickKey),
  FACTORY("KeyGenerator", { family: "symmetric", category: "key-generation" }, pickKey),
  FACTORY("SecretKeyFactory", KDF, pickSecretKeyFactory),
  FACTORY("KDF", KDF, asLiteral),
];

/** jjwt: `SignatureAlgorithm.RS256` (0.11) and `Jwts.SIG.RS256` / `Jwts.SIG.EdDSA` (0.12). */
const JWT_RULES = [
  rule("jjwt", String.raw`${B}(?:SignatureAlgorithm|Jwts\.SIG)\.(${JWT_ALG}|NONE)\b`, { category: "signature", args: false }, (m) => (m[1] === "NONE" ? false : m[1].toLowerCase())),
];

export const JAVA_RULES = [...JCA_RULES, ...JWT_RULES];

export function scanJava(source, file, opts) {
  return scanRules(source, file, JAVA_RULES, opts);
}
