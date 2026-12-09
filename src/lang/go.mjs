/**
 * Go rules. Names checked against pkg.go.dev for the standard library and golang.org/x/crypto.
 * Import aliases (`import sha "crypto/sha256"`) are not followed; selectors are matched as
 * `pkg.Func(` so an unaliased import is required (README "Limits").
 */
import { classifyAlgorithm } from "../table.mjs";
import { scanRules } from "./engine.mjs";

export const GO_EXTENSIONS = [".go"];

const PK = { family: "public-key" };
const SIG = { ...PK, category: "signature" };
const KEYX = { ...PK, category: "key-exchange" };
const KEYGEN = { ...PK, category: "key-generation" };
const HASH = { family: "hash", category: "hash", hashScope: true };
const KDF = { family: "kdf", category: "key-derivation", hashScope: true };
const SYM = { family: "symmetric", category: "encryption" };
const B = String.raw`(?<![\w.])`;
const rule = (name, re, extra, pick) => ({ name, re: new RegExp(re, "g"), args: false, ...extra, pick });
const implied = (alg) => () => alg;

const HASH_PKGS = "sha1|sha256|sha512|md5|md4|ripemd160|sha3|blake2b|blake2s";
/** `sha256.New224` -> sha-224, `sha512.Sum512_256` -> sha-512/256, `sha3.NewShake128` is not a fixed hash. */
function goHash(pkg, fn) {
  const bits = /(\d+)(?:_(\d+))?$/.exec(fn);
  if (pkg === "sha3") return bits ? `sha3-${bits[1]}` : null;
  if (pkg === "sha256") return bits ? `sha-${bits[1]}` : "sha-256";
  if (pkg === "sha512") return bits?.[2] ? `sha-512/${bits[2]}` : `sha-${bits?.[1] ?? "512"}`;
  return pkg === "sha1" ? "sha-1" : pkg;
}

const hashPkgRule = rule(
  "crypto hash",
  String.raw`${B}(${HASH_PKGS})\.(New\w*|Sum\w*)\s*\(`,
  HASH,
  (m) => {
    if (m[1] === "sha3" && /shake/i.test(m[2])) return { algorithm: "shake", primitive: `${m[1]}.${m[2]}` };
    const alg = goHash(m[1], m[2]);
    return alg ? { algorithm: alg, primitive: `${m[1]}.${m[2]}` } : false;
  },
);

/** `hmac.New(sha256.New, key)`: the hash constructor in the first argument. */
const hmacRule = rule("hmac.New", String.raw`${B}hmac\.New\s*\(\s*(?:(${HASH_PKGS})\.(New\w*)|\w+)`, HASH, (m) => (m[1] ? goHash(m[1], m[2]) : null));

const curveOf = (m) => (classifyAlgorithm(m[1].toLowerCase()) ? m[1].toLowerCase() : "ec");
const PUBLIC_KEY_RULES = [
  rule("rsa.GenerateKey", String.raw`${B}rsa\.(?:GenerateKey|GenerateMultiPrimeKey)\s*\(`, KEYGEN, implied("rsa")),
  rule("rsa.Sign", String.raw`${B}rsa\.(SignPSS|SignPKCS1v15)\s*\(`, SIG, (m) => (m[1] === "SignPSS" ? "rsa-pss" : "rsa")),
  rule("rsa.Verify", String.raw`${B}rsa\.(VerifyPSS|VerifyPKCS1v15)\s*\(`, SIG, (m) => (m[1] === "VerifyPSS" ? "rsa-pss" : "rsa")),
  rule("rsa.Encrypt", String.raw`${B}rsa\.(EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15|DecryptPKCS1v15SessionKey)\s*\(`, { ...PK, category: "encryption" }, (m) => (/OAEP/.test(m[1]) ? "rsa-oaep" : "rsa")),
  rule("ecdsa", String.raw`${B}ecdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(`, SIG, implied("ecdsa")),
  rule("ed25519", String.raw`${B}ed25519\.(GenerateKey|Sign|Verify|NewKeyFromSeed|VerifyWithOptions)\s*\(`, SIG, implied("ed25519")),
  rule("ecdh", String.raw`${B}ecdh\.(P256|P384|P521|X25519)\s*\(\s*\)`, KEYX, (m) => (m[1] === "X25519" ? "x25519" : `p-${m[1].slice(1)}`)),
  rule("elliptic", String.raw`${B}elliptic\.(P224|P256|P384|P521)\s*\(\s*\)`, KEYGEN, (m) => `p-${m[1].slice(1)}`),
  rule("dsa", String.raw`${B}dsa\.(GenerateKey|GenerateParameters|Sign|Verify)\s*\(`, SIG, implied("dsa")),
  rule("curve25519", String.raw`${B}curve25519\.(X25519|ScalarMult|ScalarBaseMult)\s*\(`, KEYX, implied("x25519")),
  rule("mlkem", String.raw`${B}mlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(768|1024)\s*\(`, { ...PK, category: "key-exchange" }, (m) => `ml-kem-${m[1]}`),
];
const KDF_RULES = [
  rule("argon2", String.raw`${B}argon2\.(Key|IDKey)\s*\(`, KDF, (m) => (m[1] === "IDKey" ? "argon2id" : "argon2i")),
  rule("scrypt", String.raw`${B}scrypt\.Key\s*\(`, KDF, implied("scrypt")),
  rule("bcrypt", String.raw`${B}bcrypt\.(GenerateFromPassword|CompareHashAndPassword)\s*\(`, KDF, implied("bcrypt")),
  rule("hkdf", String.raw`${B}hkdf\.(New|Extract|Expand)\s*\(\s*(?:(${HASH_PKGS})\.(New\w*))?`, KDF, (m) => (m[2] ? goHash(m[2], m[3]) : "hkdf")),
  rule("pbkdf2", String.raw`${B}pbkdf2\.Key\s*\([^)]*?(${HASH_PKGS})\.(New\w*)`, KDF, (m) => goHash(m[1], m[2])),
];
const SYMMETRIC_RULES = [
  rule("aes.NewCipher", String.raw`${B}aes\.NewCipher\s*\(`, SYM, implied("aes")),
  rule("cipher.NewGCM", String.raw`${B}cipher\.NewGCM(?:WithNonceSize|WithTagSize)?\s*\(`, SYM, implied("aes-gcm")),
  rule("cipher.mode", String.raw`${B}cipher\.(NewCBCEncrypter|NewCBCDecrypter|NewCTR|NewCFBEncrypter|NewCFBDecrypter|NewOFB)\s*\(`, SYM, (m) => `aes-${/CBC/.test(m[1]) ? "cbc" : /CTR/.test(m[1]) ? "ctr" : /CFB/.test(m[1]) ? "cfb" : "ofb"}`),
  rule("des", String.raw`${B}des\.(NewCipher|NewTripleDESCipher)\s*\(`, SYM, (m) => (m[1] === "NewCipher" ? "des" : "3des")),
  rule("rc4", String.raw`${B}rc4\.NewCipher\s*\(`, SYM, implied("rc4")),
  rule("chacha20poly1305", String.raw`${B}chacha20poly1305\.(New|NewX)\s*\(`, SYM, implied("chacha20-poly1305")),
  rule("chacha20", String.raw`${B}chacha20\.NewUnauthenticatedCipher\s*\(`, SYM, implied("chacha20")),
];
/** golang-jwt: `jwt.SigningMethodRS256`, `jwt.SigningMethodES384`, `jwt.SigningMethodEdDSA`, `jwt.SigningMethodHS256`. */
const JWT_RULES = [rule("jwt.SigningMethod", String.raw`${B}(?:jwt|jwtv\d)\.SigningMethod((?:RS|ES|PS|HS)(?:256|384|512)|EdDSA|None)\b`, { category: "signature" }, (m) => (m[1] === "None" ? false : m[1].toLowerCase()))];

export const GO_RULES = [hashPkgRule, hmacRule, ...PUBLIC_KEY_RULES, ...KDF_RULES, ...SYMMETRIC_RULES, ...JWT_RULES];

export function scanGo(source, file, opts) {
  return scanRules(source, file, GO_RULES, opts);
}
