/**
 * Python rules. Names checked against: hashlib / hmac (docs.python.org), pyca/cryptography
 * hazmat docs, PyJWT algorithms docs, PyCryptodome API docs. `from x import y` aliases are not
 * followed, so a bare `sha256(...)` imported from hashlib is not seen (README "Limits").
 */
import { JWT_ALG, classifyAlgorithm } from "../table.mjs";
import { LITERAL_HASH_RE } from "./common.mjs";
import { firstLiteral, scanRules } from "./engine.mjs";

export const PYTHON_EXTENSIONS = [".py"];

const PK = { family: "public-key" };
const SIG = { ...PK, category: "signature" };
const KEYX = { ...PK, category: "key-exchange" };
const KEYGEN = { ...PK, category: "key-generation" };
const HASH = { family: "hash", category: "hash" };
const KDF = { family: "kdf", category: "key-derivation" };
const SYM = { family: "symmetric", category: "encryption" };
const NOT_AFTER_NAME = String.raw`(?<![\w.])`;
const rule = (name, re, extra, pick) => ({ name, re: new RegExp(re, "g"), args: true, ...extra, pick });
const implied = (alg) => () => alg;

/** `hashes.SHA512_256` -> `sha512-256`. */
const digestName = (raw) => raw.toLowerCase().replace(/_/g, "-");
const DIGEST_FORMS = [
  /\bhashlib\.([A-Za-z0-9_]+)/,
  /\bhashes\.([A-Za-z0-9_]+)/,
  /\b(?:digestmod|hmac_hash_module|hashmod)\s*=\s*(?:\w+\.)*([A-Za-z0-9_]+)/,
  /\b(SHA\d+(?:_\d+)?|SHA3_\d+|MD5|MD4|RIPEMD160|BLAKE2[bs])\b/,
];

/** Digest named in an argument list (hashlib.sha256, hashes.SHA256(), "sha256", digestmod=SHA256), or null. */
export function digestIn(args) {
  const lit = LITERAL_HASH_RE.exec(args);
  if (lit) return digestName(lit[2]);
  for (const re of DIGEST_FORMS) {
    const m = re.exec(args);
    if (m && classifyAlgorithm(digestName(m[1]))?.id === "hash") return digestName(m[1]);
  }
  return null;
}

const SYM_NAMES = { aes: "aes", aes128: "aes-128", aes256: "aes-256", tripledes: "3des", des3: "3des", arc4: "rc4", chacha20: "chacha20", blowfish: "blowfish", camellia: "camellia", sm4: "sm4", des: "des" };
const AEAD_NAMES = { aesgcm: "aes-gcm", aesgcmsiv: "aes-gcm-siv", aesccm: "aes-ccm", aessiv: "aes-siv", aesocb3: "aes-ocb", chacha20poly1305: "chacha20-poly1305" };

/** `Cipher(algorithms.AES(key), modes.GCM(iv))` -> aes-gcm; false when the call names no algorithm class. */
function pickCipher(_m, args) {
  const alg = /\balgorithms\.(\w+)/.exec(args);
  if (!alg) return false;
  const name = SYM_NAMES[alg[1].toLowerCase()] ?? alg[1].toLowerCase();
  const mode = /\bmodes\.(\w+)/.exec(args);
  return name.startsWith("aes") && mode ? `${name}-${mode[1].toLowerCase()}` : name;
}

/** PyCryptodome `AES.new(key, AES.MODE_GCM)`. */
function pickCryptodomeCipher(m, args) {
  const mode = /\bMODE_(\w+)/.exec(args);
  const base = { aes: "aes", des3: "3des", des: "des", arc4: "rc4", blowfish: "blowfish", chacha20_poly1305: "chacha20-poly1305", chacha20: "chacha20", xchacha20: "chacha20", salsa20: "salsa20" }[m[1].toLowerCase()] ?? m[1].toLowerCase();
  return base === "aes" && mode ? `aes-${mode[1].toLowerCase()}` : base;
}

function pickCurve(_m, args) {
  const named = /\bec\.([A-Za-z0-9_]+)/.exec(args) ?? /\bcurve\s*=\s*["']([^"']+)["']/.exec(args);
  const name = named?.[1].toLowerCase();
  return name && classifyAlgorithm(name) ? name : "ec";
}

/** PyJWT / python-jose: `algorithm="RS256"`, `algorithms=["RS256", ...]`, authlib header `{"alg": "RS256"}`. */
function pickJwt(_m, args) {
  const algs = [];
  const one = new RegExp(String.raw`\balgorithm\s*=\s*["'](${JWT_ALG})["']|["']alg["']\s*:\s*["'](${JWT_ALG})["']`, "g");
  for (const m of args.matchAll(one)) algs.push(m[1] ?? m[2]);
  for (const arr of args.matchAll(/\balgorithms\s*=\s*\[([^\]]{0,300})\]/g)) {
    for (const m of arr[1].matchAll(new RegExp(String.raw`["'](${JWT_ALG})["']`, "g"))) algs.push(m[1]);
  }
  return algs.length > 0 ? algs.map((a) => a.toLowerCase()) : null;
}

const HASHLIB_NAMES = "sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|sha512_224|sha512_256|md5|blake2b|blake2s";
const CRYPTODOME_HASHES = "SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_224|SHA3_256|SHA3_384|SHA3_512|MD5|MD4|RIPEMD160|BLAKE2b|BLAKE2s";
const HASH_RULES = [
  rule("hashlib", String.raw`${NOT_AFTER_NAME}hashlib\.(${HASHLIB_NAMES})\s*\(`, { ...HASH, hashScope: true, args: false }, (m) => ({ algorithm: digestName(m[1]), primitive: `hashlib.${m[1]}` })),
  rule("hashlib.new", String.raw`${NOT_AFTER_NAME}hashlib\.new\s*\(`, { ...HASH, hashScope: true }, (_m, a) => firstLiteral(a)),
  rule("hashlib.pbkdf2_hmac", String.raw`${NOT_AFTER_NAME}hashlib\.pbkdf2_hmac\s*\(`, { ...KDF, hashScope: true }, (_m, a) => firstLiteral(a)),
  rule("hmac", String.raw`${NOT_AFTER_NAME}(?:hmac|HMAC)\.(?:new|digest|HMAC)\s*\(`, { ...HASH, hashScope: true }, (_m, a) => digestIn(a)),
  rule("hashes.Hash", String.raw`${NOT_AFTER_NAME}(?:\w+\.)*hashes\.Hash\s*\(`, { ...HASH, hashScope: true }, (_m, a) => digestIn(a)),
  rule("Crypto.Hash", String.raw`${NOT_AFTER_NAME}(${CRYPTODOME_HASHES})\.new\s*\(`, { ...HASH, hashScope: true, args: false }, (m) => ({ algorithm: digestName(m[1]), primitive: `${m[1]}.new` })),
];
const KDF_RULES = [
  rule("PBKDF2", String.raw`${NOT_AFTER_NAME}(?:\w+\.)*(?:PBKDF2HMAC|PBKDF2)\s*\(`, { ...KDF, hashScope: true }, (_m, a) => digestIn(a) ?? "pbkdf2"),
  rule("HKDF", String.raw`${NOT_AFTER_NAME}(?:\w+\.)*HKDF(?:Expand)?\s*\(`, { ...KDF, hashScope: true }, (_m, a) => digestIn(a) ?? "hkdf"),
  rule("scrypt", String.raw`${NOT_AFTER_NAME}(?:hashlib\.)?[sS]crypt\s*\(`, { ...KDF, hashScope: true, args: false }, implied("scrypt")),
  rule("argon2", String.raw`${NOT_AFTER_NAME}(?:argon2\.(?:PasswordHasher|hash_password\w*|low_level\.\w+)|Argon2(?:id|i|d)?)\s*\(`, { ...KDF, args: false }, (m) => /argon2(?:id|i|d)?/i.exec(m[0])[0]),
  rule("bcrypt", String.raw`${NOT_AFTER_NAME}bcrypt\.(?:hashpw|checkpw|gensalt|kdf)\s*\(`, { ...KDF, args: false }, implied("bcrypt")),
  rule("ConcatKDF/X963KDF/KBKDF", String.raw`${NOT_AFTER_NAME}(?:\w+\.)*(ConcatKDFHash|ConcatKDFHMAC|X963KDF|KBKDFHMAC|KBKDFCMAC)\s*\(`, { ...KDF, args: false }, (m) => m[1].toLowerCase()),
];
const PUBLIC_KEY_RULES = [
  rule("rsa.generate_private_key", String.raw`${NOT_AFTER_NAME}rsa\.generate_private_key\s*\(`, { ...KEYGEN, args: false }, implied("rsa")),
  rule("RSA", String.raw`${NOT_AFTER_NAME}RSA\.(?:generate|import_key|importKey|construct)\s*\(`, { ...KEYGEN, args: false }, implied("rsa")),
  rule("padding.OAEP", String.raw`${NOT_AFTER_NAME}padding\.OAEP\s*\(`, { ...PK, category: "encryption", args: false }, implied("rsa-oaep")),
  rule("padding.PSS", String.raw`${NOT_AFTER_NAME}padding\.PSS\s*\(`, { ...SIG, args: false }, implied("rsa-pss")),
  rule("padding.PKCS1v15", String.raw`${NOT_AFTER_NAME}padding\.PKCS1v15\s*\(`, { ...PK, args: false }, implied("rsa")),
  rule("pkcs1_15", String.raw`${NOT_AFTER_NAME}pkcs1_15\.new\s*\(`, { ...SIG, args: false }, implied("rsa")),
  rule("pss", String.raw`${NOT_AFTER_NAME}pss\.new\s*\(`, { ...SIG, args: false }, implied("rsa-pss")),
  rule("PKCS1_OAEP", String.raw`${NOT_AFTER_NAME}PKCS1_OAEP\.new\s*\(`, { ...PK, category: "encryption", args: false }, implied("rsa-oaep")),
  rule("PKCS1_v1_5", String.raw`${NOT_AFTER_NAME}PKCS1_v1_5\.new\s*\(`, { ...PK, category: "encryption", args: false }, implied("rsa")),
  rule("ec.generate_private_key", String.raw`${NOT_AFTER_NAME}ec\.(?:generate_private_key|derive_private_key)\s*\(`, KEYGEN, pickCurve),
  rule("ECC", String.raw`${NOT_AFTER_NAME}ECC\.(?:generate|import_key|construct)\s*\(`, KEYGEN, pickCurve),
  rule("ec.ECDSA", String.raw`${NOT_AFTER_NAME}ec\.ECDSA\s*\(`, { ...SIG, args: false }, implied("ecdsa")),
  rule("ec.ECDH", String.raw`${NOT_AFTER_NAME}ec\.ECDH\s*\(`, { ...KEYX, args: false }, implied("ecdh")),
  rule("DSS", String.raw`${NOT_AFTER_NAME}DSS\.new\s*\(`, { ...SIG, args: false }, implied("dsa")),
  rule("eddsa", String.raw`${NOT_AFTER_NAME}eddsa\.new\s*\(`, { ...SIG, args: false }, implied("eddsa")),
  rule("dsa.generate", String.raw`${NOT_AFTER_NAME}dsa\.generate_(?:private_key|parameters)\s*\(`, { ...KEYGEN, args: false }, implied("dsa")),
  rule("dh.generate_parameters", String.raw`${NOT_AFTER_NAME}dh\.generate_parameters\s*\(`, { ...KEYX, args: false }, implied("dh")),
  rule("Ed25519/Ed448", String.raw`(?<!\w)(Ed25519|Ed448)(?:PrivateKey|PublicKey)\.\w+\s*\(`, { ...SIG, args: false }, (m) => m[1]),
  rule("X25519/X448", String.raw`(?<!\w)(X25519|X448)(?:PrivateKey|PublicKey)\.\w+\s*\(`, { ...KEYX, args: false }, (m) => m[1]),
];
const SYMMETRIC_RULES = [
  rule("Cipher", String.raw`${NOT_AFTER_NAME}(?:\w+\.)*Cipher\s*\(`, SYM, pickCipher),
  rule("AEAD", String.raw`(?<![\w])(AESGCMSIV|AESGCM|AESCCM|AESSIV|AESOCB3|ChaCha20Poly1305)\s*\(`, { ...SYM, args: false }, (m) => AEAD_NAMES[m[1].toLowerCase()]),
  rule("Crypto.Cipher", String.raw`${NOT_AFTER_NAME}(AES|DES3|DES|ARC4|Blowfish|ChaCha20_Poly1305|ChaCha20|XChaCha20|Salsa20)\.new\s*\(`, SYM, pickCryptodomeCipher),
];
const JWT_RULES = [rule("jwt", String.raw`${NOT_AFTER_NAME}(?:jwt|jws)\.(?:encode|decode|sign|verify)\s*\(`, { category: "signature" }, pickJwt)];

export const PYTHON_RULES = [...HASH_RULES, ...KDF_RULES, ...PUBLIC_KEY_RULES, ...SYMMETRIC_RULES, ...JWT_RULES];

export function scanPython(source, file, opts) {
  return scanRules(source, file, PYTHON_RULES, opts);
}
