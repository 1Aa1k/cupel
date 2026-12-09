/** Algorithm classification table shared by every language module. Plain data: add a row to teach the scanner a name. */
export const HASH_NAME = String.raw`sha-?1|sha-?(?:224|256|384|512)(?:[-/]?(?:224|256))?|sha3-(?:224|256|384|512)|md[45]|ripemd-?160|blake2[bs]\d*`;
/**
 * CLASSIFICATION TABLE (plain data; add a row to teach the scanner an algorithm).
 * Every finding carries a risk `family`, the one used by quantum/AI-risk triage:
 *   public-key  RSA, ECDSA, Ed25519/Ed448, DH/ECDH/X25519: broken by a large quantum computer
 *   symmetric   AES, ChaCha20, 3DES: key sizes matter, not replaced wholesale
 *   hash        SHA-*, MD5, HMAC, HS256: digests and MACs
 *   kdf         scrypt, pbkdf2, hkdf, argon2, bcrypt: password / key derivation
 * and a `category` (hash | signature | encryption | key-exchange | key-derivation |
 * key-generation | key-import | unknown).
 * `match` is an anchored, case-insensitive regex source tested against a whole string
 * literal; the first row that matches wins, so specific rows sit above general ones.
 * `category: null` = the name alone does not say (RSA keys sign and encrypt).
 * `preferHash`: when the literal names a keyed construction (HMAC, PBKDF2, HKDF) the
 * digest literal beside it is the reported algorithm, as it was before this table.
 */
export const FAMILIES = Object.freeze(["public-key", "symmetric", "hash", "kdf"]);
export const AES_NAME = String.raw`aes(?:[-_]?(?:128|192|256))?(?:[-_](?:gcm-siv|gcm|cbc|ctr|ecb|ccm|ocb|cfb\d*|ofb|kw|xts|wrap|siv))?`;
export const JWT_ALG = String.raw`(?:RS|ES|PS|HS)(?:256|384|512)|ES256K|EdDSA`;
export const ALGORITHM_TABLE = Object.freeze([
  // Post-quantum (FIPS 203/204/205 and their pre-standard names). Still `public-key` family: they are public-key schemes.
  { id: "pqc", match: String.raw`ml-?kem(?:-?\d+)?|ml-?dsa(?:-?\d+)?|slh-?dsa[\w-]*|kyber(?:-?\d+)?|dilithium(?:-?\d+)?|sphincs\+?[\w-]*`, family: "public-key", category: null },
  { id: "rsa-encryption", match: String.raw`rsa-?oaep\w*|rsaes[\w-]*`, family: "public-key", category: "encryption" },
  { id: "rsa-signature", match: String.raw`rsassa[\w-]*|rsa-pss|rsa-(?:sha|md|ripemd)[\w-]*|sha\d+withrsaencryption|(?:rs|ps)(?:256|384|512)`, family: "public-key", category: "signature" },
  { id: "rsa", match: String.raw`rsa(?:-?\d{3,5})?`, family: "public-key", category: null },
  { id: "ecdsa", match: String.raw`ecdsa(?:-with-[\w-]+)?|es(?:256k?|384|512)`, family: "public-key", category: "signature" },
  { id: "eddsa", match: String.raw`ed25519|ed448|eddsa`, family: "public-key", category: "signature" },
  { id: "dsa", match: String.raw`dsa(?:-[\w-]+)?`, family: "public-key", category: "signature" },
  { id: "key-exchange", match: String.raw`ecdh|xdh|x25519|x448|dh|dhkem|diffie-?hellman|modp\d+`, family: "public-key", category: "key-exchange" },
  { id: "ec-curve", match: String.raw`ec|prime\d+v\d|secp\d+[a-z]\d|p-(?:224|256|384|521)`, family: "public-key", category: null },
  { id: "aes", match: AES_NAME, family: "symmetric", category: "encryption" },
  { id: "chacha", match: String.raw`x?chacha20(?:-poly1305)?|salsa20`, family: "symmetric", category: "encryption" },
  { id: "legacy-symmetric", match: String.raw`des(?:-ede3?)?(?:-[a-z0-9]+)?|3des|des3|rc4|bf-[a-z0-9]+|blowfish|camellia[\w-]*|aria[\w-]*|sm4[\w-]*`, family: "symmetric", category: "encryption" },
  { id: "hmac", match: "hmac", family: "hash", category: "hash", preferHash: true },
  { id: "jwt-hs", match: "hs(?:256|384|512)", family: "hash", category: "signature" },
  { id: "pbkdf2", match: "pbkdf2", family: "kdf", category: "key-derivation", preferHash: true },
  { id: "hkdf", match: "hkdf", family: "kdf", category: "key-derivation", preferHash: true },
  { id: "kdf", match: String.raw`scrypt|argon2(?:id|i|d)?|bcrypt|x963kdf|concatkdf\w*|kbkdf\w*`, family: "kdf", category: "key-derivation" },
  { id: "hash", match: null, family: "hash", category: "hash" }, // match filled from HASH_NAME below
]);
/** Strings worth reporting as a bare MENTION (comment, header name, constant) rather than a call. */
export const MENTION_TERMS = String.raw`ed25519|ed448|x25519|x448|ecdsa|ecdh|secp256[kr]1|prime256v1|rsa-?oaep|rsa-?pss|rsassa-pkcs1-v1_5|rsa|aes-(?:128|192|256)-(?:gcm|cbc|ctr|ecb|ccm)|aes-(?:gcm|cbc|ctr)|chacha20-poly1305|ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|sphincs\+?`;
export const MENTION_RE = new RegExp(String.raw`(?<![A-Za-z0-9])(?:${MENTION_TERMS})(?![A-Za-z0-9])`, "gi");

const COMPILED_TABLE = ALGORITHM_TABLE.map((row) => ({
  ...row,
  re: new RegExp(`^(?:${row.match ?? HASH_NAME})$`, "i"),
}));

/** The table row for an algorithm string, or null. */
export function classifyAlgorithm(raw) {
  const s = String(raw).trim();
  if (s.length === 0 || s.length > 64) return null;
  return COMPILED_TABLE.find((row) => row.re.test(s)) ?? null;
}

/** Hash names get the legacy dash-stripping (`SHA-256` -> `sha256`); everything else is just lower-cased. */
export function canonicalLiteral(raw) {
  const row = classifyAlgorithm(raw);
  return row?.id === "hash" ? normaliseAlgorithm(raw) : String(raw).trim().toLowerCase();
}

/** `SHA-256`, `sha256`, `sha-256` all become `sha256`. */
export function normaliseAlgorithm(raw) {
  const lower = String(raw).trim().toLowerCase();
  return lower.startsWith("sha3") ? lower : lower.replace(/-/g, "");
}
