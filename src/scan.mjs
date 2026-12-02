/**
 * Cupel scanner core. Line-based pattern matching, NOT a parser: see README "Limits".
 * Pure functions (scanSource, scanCrypto, classifyAlgorithm) plus a directory walker.
 *
 * Blind spots, summarised:
 *   - A match inside a comment or string literal counts as a finding.
 *   - The algorithm argument is only looked for in the few lines after the opening paren.
 *   - Algorithms built from strings or variables read `dynamic`, never resolved.
 *   - Aliased imports other than node:crypto named imports, and wrapper functions, are not seen.
 *   - crypto.sign / verify take their algorithm from the key, so they read `dynamic`.
 *   - Files with a NUL byte, or a line over MAX_LINE_CHARS (minified bundle), are skipped.
 *   - A line containing `cupel: ignore` (or directly below one) is skipped and counted.
 * Treat a pass as "no known pattern found", not as proof.
 */
import { readdirSync, readFileSync, statSync, lstatSync } from "node:fs";
import path from "node:path";
import { quantumOf } from "./quantum.mjs";

export const EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"]);
export const SKIP_DIRS = new Set(["node_modules", ".next", "dist", "build", "coverage", ".git"]);
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_FILES = 20000;
/** Lines after a call line searched for its algorithm argument. */
export const LOOKAHEAD_LINES = 4;

const HASH_NAME = String.raw`sha-?1|sha-?(?:224|256|384|512)(?:[-/]?(?:224|256))?|sha3-(?:224|256|384|512)|md[45]|ripemd-?160|blake2[bs]\d*`;
const LITERAL_HASH_RE = new RegExp(String.raw`(["'\`])(${HASH_NAME})\1`, "i");
const ANCHORED_LITERAL_RE = /^\s*(?:\{\s*name\s*:\s*)?(["'`])([^"'`$\n]+)\1/;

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
const AES_NAME = String.raw`aes(?:[-_]?(?:128|192|256))?(?:[-_](?:gcm|cbc|ctr|ecb|ccm|ocb|cfb\d*|ofb|kw|xts|wrap|siv))?`;
const JWT_ALG = String.raw`(?:RS|ES|PS|HS)(?:256|384|512)|ES256K|EdDSA`;
export const ALGORITHM_TABLE = Object.freeze([
  // Post-quantum (FIPS 203/204/205 and their pre-standard names). Still `public-key` family: they are public-key schemes.
  { id: "pqc", match: String.raw`ml-?kem(?:-?\d+)?|ml-?dsa(?:-?\d+)?|slh-?dsa[\w-]*|kyber(?:-?\d+)?|dilithium(?:-?\d+)?|sphincs\+?[\w-]*`, family: "public-key", category: null },
  { id: "rsa-encryption", match: String.raw`rsa-?oaep\w*|rsaes[\w-]*`, family: "public-key", category: "encryption" },
  { id: "rsa-signature", match: String.raw`rsassa[\w-]*|rsa-pss|rsa-(?:sha|md|ripemd)[\w-]*|sha\d+withrsaencryption|(?:rs|ps)(?:256|384|512)`, family: "public-key", category: "signature" },
  { id: "rsa", match: String.raw`rsa(?:-?\d{3,5})?`, family: "public-key", category: null },
  { id: "ecdsa", match: String.raw`ecdsa(?:-with-[\w-]+)?|es(?:256k?|384|512)`, family: "public-key", category: "signature" },
  { id: "eddsa", match: String.raw`ed25519|ed448|eddsa`, family: "public-key", category: "signature" },
  { id: "dsa", match: String.raw`dsa(?:-[\w-]+)?`, family: "public-key", category: "signature" },
  { id: "key-exchange", match: String.raw`ecdh|x25519|x448|dh|diffie-?hellman|modp\d+`, family: "public-key", category: "key-exchange" },
  { id: "ec-curve", match: String.raw`ec|prime\d+v\d|secp\d+[a-z]\d|p-(?:256|384|521)`, family: "public-key", category: null },
  { id: "aes", match: AES_NAME, family: "symmetric", category: "encryption" },
  { id: "chacha", match: String.raw`x?chacha20(?:-poly1305)?|salsa20`, family: "symmetric", category: "encryption" },
  { id: "legacy-symmetric", match: String.raw`des(?:-ede3?)?(?:-[a-z0-9]+)?|3des|des3|rc4|bf-[a-z0-9]+|blowfish|camellia[\w-]*|aria[\w-]*|sm4[\w-]*`, family: "symmetric", category: "encryption" },
  { id: "hmac", match: "hmac", family: "hash", category: "hash", preferHash: true },
  { id: "jwt-hs", match: "hs(?:256|384|512)", family: "hash", category: "signature" },
  { id: "pbkdf2", match: "pbkdf2", family: "kdf", category: "key-derivation", preferHash: true },
  { id: "hkdf", match: "hkdf", family: "kdf", category: "key-derivation", preferHash: true },
  { id: "kdf", match: String.raw`scrypt|argon2(?:id|i|d)?|bcrypt`, family: "kdf", category: "key-derivation" },
  { id: "hash", match: null, family: "hash", category: "hash" }, // match filled from HASH_NAME below
]);
/** Strings worth reporting as a bare MENTION (comment, header name, constant) rather than a call. */
export const MENTION_TERMS = String.raw`ed25519|ed448|x25519|x448|ecdsa|ecdh|secp256[kr]1|prime256v1|rsa-?oaep|rsa-?pss|rsassa-pkcs1-v1_5|rsa|aes-(?:128|192|256)-(?:gcm|cbc|ctr|ecb|ccm)|aes-(?:gcm|cbc|ctr)|chacha20-poly1305|ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|sphincs\+?`;
const MENTION_RE = new RegExp(String.raw`(?<![A-Za-z0-9])(?:${MENTION_TERMS})(?![A-Za-z0-9])`, "gi");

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
function canonicalLiteral(raw) {
  const row = classifyAlgorithm(raw);
  return row?.id === "hash" ? normaliseAlgorithm(raw) : String(raw).trim().toLowerCase();
}

const HASH_KEY_RE = /\bhash\s*:\s*(["'`])([^"'`$\n]+)\1/;
/** Opt-out marker: on the call line or the line directly above it. */
export const IGNORE_MARKER = "cupel: ignore";

// kind: "first-arg" = algorithm is the leading string argument,
//       "window"    = algorithm is a hash literal somewhere in the call,
//       "required"  = only a finding when a hash literal is in the window,
//       "hash-key"  = always a finding; algorithm is a `hash: "<name>"` literal in
//                     the call window (Web Crypto key derivation), else dynamic,
//       "none"      = no hash name applies (reported as n/a).
// family / category on each row are the fixed labels for that call; a row without them
// takes them from the ALGORITHM_TABLE row its algorithm literal matches.
const HASH_META = { family: "hash", category: "hash" };
const KDF_META = { family: "kdf", category: "key-derivation" };
const PRIMITIVES = [
  { name: "createHash", re: /(?<![\w$.])(?:\w+\.)?createHash\s*\(/g, kind: "first-arg", ...HASH_META },
  { name: "createHmac", re: /(?<![\w$.])(?:\w+\.)?createHmac\s*\(/g, kind: "first-arg", ...HASH_META },
  { name: "subtle.digest", re: /\bsubtle\s*\.\s*digest\s*\(/g, kind: "first-arg", ...HASH_META },
  { name: "subtle.sign", re: /\bsubtle\s*\.\s*sign\s*\(/g, kind: "required", ...HASH_META },
  { name: "subtle.verify", re: /\bsubtle\s*\.\s*verify\s*\(/g, kind: "required", ...HASH_META },
  { name: "subtle.importKey", re: /\bsubtle\s*\.\s*importKey\s*\(/g, kind: "required", ...HASH_META },
  { name: "subtle.deriveBits", re: /\bsubtle\s*\.\s*deriveBits\s*\(/g, kind: "hash-key", ...KDF_META },
  { name: "subtle.deriveKey", re: /\bsubtle\s*\.\s*deriveKey\s*\(/g, kind: "hash-key", ...KDF_META },
  { name: "pbkdf2", re: /(?<![\w$])(?:\w+\.)?pbkdf2(?:Sync)?\s*\(/g, kind: "window", ...KDF_META },
  { name: "hkdf", re: /(?<![\w$])(?:\w+\.)?hkdf(?:Sync)?\s*\(/g, kind: "first-arg", ...KDF_META },
  { name: "scrypt", re: /(?<![\w$])(?:\w+\.)?scrypt(?:Sync)?\s*\(/g, kind: "none", ...KDF_META },
];

// --crypto scope. kinds (all read the balanced argument list of the call):
//   "first-arg"    leading string literal is the algorithm, else dynamic
//   "implied"      the call itself fixes the algorithm (`implied`)
//   "dynamic"      the algorithm lives in a key object, never a literal
//   "args-literal" first algorithm-table literal anywhere in the arguments
//   "jwt"          a JWT alg literal (RS256, ES256, EdDSA, HS256 ...) near the call
// These replace the legacy "required" / "hash-key" subtle rows, which only fire on a hash name.
const UPGRADED_LEGACY = new Set(["subtle.sign", "subtle.verify", "subtle.importKey", "subtle.deriveBits", "subtle.deriveKey"]);
const SIG = { family: "public-key", category: "signature" };
const KEYX = { family: "public-key", category: "key-exchange" };
const NODE_CRYPTO_PRIMITIVES = [
  { name: "createSign", re: /(?<![\w$.])(?:\w+\.)?createSign\s*\(/g, kind: "first-arg", ...SIG },
  { name: "createVerify", re: /(?<![\w$.])(?:\w+\.)?createVerify\s*\(/g, kind: "first-arg", ...SIG },
  { name: "generateKeyPair", re: /(?<![\w$.])(?:\w+\.)?generateKeyPair(?:Sync)?\s*\(/g, kind: "first-arg", family: "public-key", fallbackCategory: "key-generation" },
  { name: "createCipheriv", re: /(?<![\w$.])(?:\w+\.)?createCipher(?:iv)?\s*\(/g, kind: "first-arg", family: "symmetric", category: "encryption" },
  { name: "createDecipheriv", re: /(?<![\w$.])(?:\w+\.)?createDecipher(?:iv)?\s*\(/g, kind: "first-arg", family: "symmetric", category: "encryption" },
  { name: "publicEncrypt", re: /(?<![\w$.])(?:\w+\.)?(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\s*\(/g, kind: "implied", implied: "rsa", family: "public-key", category: "encryption" },
  { name: "createECDH", re: /(?<![\w$.])(?:\w+\.)?createECDH\s*\(/g, kind: "first-arg", ...KEYX },
  { name: "createDiffieHellman", re: /(?<![\w$.])(?:\w+\.)?(?:createDiffieHellman|getDiffieHellman)\s*\(/g, kind: "implied", implied: "dh", ...KEYX },
  { name: "diffieHellman", re: /(?<![\w$.])(?:\w+\.)?diffieHellman\s*\(/g, kind: "dynamic", ...KEYX },
  { name: "argon2", re: /(?<![\w$])(?:\w+\.)?argon2(?:Sync)?\s*\(|(?<![\w$.])argon2(?:id|i|d)?\.(?:hash|verify)\s*\(/g, kind: "implied", implied: "argon2", ...KDF_META },
  { name: "bcrypt", re: /(?<![\w$.])bcrypt(?:js)?\.(?:hash|hashSync|compare|compareSync|genSalt|genSaltSync)\s*\(/g, kind: "implied", implied: "bcrypt", ...KDF_META },
  { name: "subtle.sign", re: /\bsubtle\s*\.\s*sign\s*\(/g, kind: "args-literal", fallbackCategory: "signature" },
  { name: "subtle.verify", re: /\bsubtle\s*\.\s*verify\s*\(/g, kind: "args-literal", fallbackCategory: "signature" },
  { name: "subtle.encrypt", re: /\bsubtle\s*\.\s*encrypt\s*\(/g, kind: "args-literal", fallbackCategory: "encryption" },
  { name: "subtle.decrypt", re: /\bsubtle\s*\.\s*decrypt\s*\(/g, kind: "args-literal", fallbackCategory: "encryption" },
  { name: "subtle.generateKey", re: /\bsubtle\s*\.\s*generateKey\s*\(/g, kind: "args-literal", fallbackCategory: "key-generation" },
  { name: "subtle.importKey", re: /\bsubtle\s*\.\s*importKey\s*\(/g, kind: "args-literal", fallbackCategory: "key-import" },
  { name: "subtle.deriveBits", re: /\bsubtle\s*\.\s*deriveBits\s*\(/g, kind: "args-literal", fallbackCategory: "key-derivation" },
  { name: "subtle.deriveKey", re: /\bsubtle\s*\.\s*deriveKey\s*\(/g, kind: "args-literal", fallbackCategory: "key-derivation" },
  // jose / jsonwebtoken. The alg may sit in a chained call after the constructor.
  { name: "jwt.sign", re: /(?<![\w$.])(?:new\s+)?(?:SignJWT|CompactSign|FlattenedSign)\s*\(|(?<![\w$.])(?:jwt|jsonwebtoken|jws)\.sign\s*\(/g, kind: "jwt", category: "signature" },
  { name: "jwt.verify", re: /(?<![\w$.])(?:jwtVerify|compactVerify|flattenedVerify)\s*\(|(?<![\w$.])(?:jwt|jsonwebtoken|jws)\.verify\s*\(/g, kind: "jwt", category: "signature" },
  { name: "jwt.encrypt", re: /(?<![\w$.])(?:new\s+)?(?:EncryptJWT|CompactEncrypt)\s*\(|(?<![\w$.])(?:jwtDecrypt|compactDecrypt)\s*\(/g, kind: "jwt", category: "encryption" },
];
/** node:crypto functions that may be imported under another local name (aliases are resolved per file). */
const ALIASABLE = new Map(NODE_CRYPTO_PRIMITIVES.filter((p) => !p.name.startsWith("subtle.") && !p.name.startsWith("jwt.")).map((p) => [p.name, p]));
const SIGN_VERIFY = [
  { name: "crypto.sign", kind: "first-arg", ...SIG },
  { name: "crypto.verify", kind: "first-arg", ...SIG },
];
for (const p of [...NODE_CRYPTO_PRIMITIVES, ...SIGN_VERIFY]) p.scope = "crypto"; // marks rows that resolve through resolveCrypto
const MAX_ARGS_CHARS = 2000;
const MAX_LINE_CHARS = 20000;
const LOCAL_NAME_RE = /^[\w$]+$/;
const LITERAL_RE = /(["'`])([^"'`$\n]{1,64})\1/g;
const JWT_ALG_LINE_RE = new RegExp(String.raw`\b(?:alg|algorithm)\s*:\s*(["'])(${JWT_ALG})\1`, "g");
const JWT_ALGS_ARRAY_RE = /\balgorithms\s*:\s*\[([^\]]{0,300})\]/g;
const JWT_ALG_ITEM_RE = new RegExp(String.raw`(["'])(${JWT_ALG})\1`, "g");

/** `SHA-256`, `sha256`, `sha-256` all become `sha256`. */
export function normaliseAlgorithm(raw) {
  const lower = String(raw).trim().toLowerCase();
  return lower.startsWith("sha3") ? lower : lower.replace(/-/g, "");
}

function windowText(lines, index, from) {
  const rest = lines[index].slice(from);
  const more = lines.slice(index + 1, index + 1 + LOOKAHEAD_LINES);
  return [rest, ...more].join("\n");
}

function resolveAlgorithm(kind, text) {
  if (kind === "none") return "n/a";
  if (kind === "hash-key") {
    const m = HASH_KEY_RE.exec(text);
    return m ? normaliseAlgorithm(m[2]) : "dynamic";
  }
  if (kind === "first-arg") {
    const m = ANCHORED_LITERAL_RE.exec(text);
    return m ? normaliseAlgorithm(m[2]) : "dynamic";
  }
  const m = LITERAL_HASH_RE.exec(text);
  return m ? normaliseAlgorithm(m[2]) : "dynamic";
}

function isIgnored(lines, index) {
  return lines[index].includes(IGNORE_MARKER) || (index > 0 && lines[index - 1].includes(IGNORE_MARKER));
}

function makeFinding(file, line, prim, algorithm, row) {
  const hit = row === undefined ? classifyAlgorithm(algorithm === "n/a" ? prim.name : algorithm) : row;
  return {
    file,
    line,
    primitive: prim.name,
    algorithm,
    family: prim.family ?? hit?.family ?? "unknown",
    category: prim.category ?? hit?.category ?? prim.fallbackCategory ?? "unknown",
    quantum: quantumOf(hit, algorithm === "n/a" ? prim.name : algorithm),
  };
}

/** Text of a call's argument list, from just after `(` to its matching `)` (bounded). */
function callArgs(lines, index, from) {
  let depth = 0;
  let out = "";
  const last = Math.min(lines.length, index + 1 + LOOKAHEAD_LINES);
  for (let j = index; j < last; j += 1) {
    const text = j === index ? lines[j].slice(from) : lines[j];
    for (const ch of text) {
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        if (depth === 0) return out;
        depth -= 1;
      }
      out += ch;
      if (out.length > MAX_ARGS_CHARS) return out;
    }
    out += "\n";
  }
  return out;
}

/** First algorithm-table literal in `args`; a bare hash literal only wins when nothing else does. */
function resolveArgsLiteral(args) {
  let hash = null;
  for (const m of args.matchAll(LITERAL_RE)) {
    const row = classifyAlgorithm(m[2]);
    if (!row) continue;
    if (row.id === "hash") {
      hash ??= { raw: m[2], row };
      continue;
    }
    if (row.preferHash && hash) return { algorithm: canonicalLiteral(hash.raw), row };
    return { algorithm: canonicalLiteral(m[2]), row };
  }
  return hash ? { algorithm: canonicalLiteral(hash.raw), row: hash.row } : { algorithm: "dynamic", row: null };
}

function jwtAlgsInText(text) {
  const algs = [];
  for (const m of text.matchAll(JWT_ALG_LINE_RE)) algs.push(m[2]);
  for (const arr of text.matchAll(JWT_ALGS_ARRAY_RE)) for (const m of arr[1].matchAll(JWT_ALG_ITEM_RE)) algs.push(m[2]);
  return algs;
}

/** JWT alg literals from the call line to the end of its statement; records the lines they sit on. */
function resolveJwt(lines, index, from, consumed) {
  const found = [];
  const last = Math.min(lines.length, index + 1 + LOOKAHEAD_LINES);
  for (let j = index; j < last; j += 1) {
    let text = j === index ? lines[j].slice(from) : lines[j];
    const stop = text.indexOf(";");
    if (stop !== -1) text = text.slice(0, stop);
    for (const alg of jwtAlgsInText(text)) {
      found.push(alg.toLowerCase());
      consumed.add(j);
    }
    if (stop !== -1) break;
  }
  return found.length > 0 ? found : ["dynamic"];
}

/** Results for one call: [{ algorithm, row? }]. */
function resolveCrypto(prim, lines, index, from, consumed) {
  if (prim.kind === "implied") return [{ algorithm: prim.implied }];
  if (prim.kind === "dynamic") return [{ algorithm: "dynamic" }];
  if (prim.kind === "jwt") return resolveJwt(lines, index, from, consumed).map((algorithm) => ({ algorithm }));
  const args = callArgs(lines, index, from);
  if (prim.kind === "args-literal") return [resolveArgsLiteral(args)];
  const m = ANCHORED_LITERAL_RE.exec(args);
  return [{ algorithm: m ? canonicalLiteral(m[2]) : "dynamic" }];
}

/** Local names `node:crypto` is imported under in this file: namespaces and per-function aliases. */
function cryptoImports(source) {
  const namespaces = new Set(["crypto"]);
  const named = [];
  const S = String.raw`["'](?:node:)?crypto["']`;
  for (const re of [new RegExp(String.raw`import\s+(?:type\s+)?(?:[\w$]+\s*,\s*)?\{([^}]{0,2000})\}\s*from\s*${S}`, "g"), new RegExp(String.raw`(?:const|let|var)\s*\{([^}]{0,2000})\}\s*=\s*require\(\s*${S}\s*\)`, "g")]) {
    for (const m of source.matchAll(re)) {
      for (const item of m[1].split(",")) {
        const p = /^\s*(?:type\s+)?([\w$]+)(?:\s+as\s+([\w$]+)|\s*:\s*([\w$]+))?\s*$/.exec(item);
        if (p) named.push({ orig: p[1], local: p[2] ?? p[3] ?? p[1] });
      }
    }
  }
  for (const re of [new RegExp(String.raw`import\s+(?:\*\s+as\s+)?([\w$]+)\s+from\s*${S}`, "g"), new RegExp(String.raw`(?:const|let|var)\s+([\w$]+)\s*=\s*require\(\s*${S}\s*\)`, "g")]) {
    for (const m of source.matchAll(re)) namespaces.add(m[1]);
  }
  return { namespaces, named };
}

/** Primitive rows for this file: shared rows plus crypto.sign/verify and any import aliases. */
function cryptoPrimitivesFor(source) {
  const { namespaces, named } = cryptoImports(source);
  const rows = NODE_CRYPTO_PRIMITIVES.slice();
  const ns = [...namespaces].filter((n) => LOCAL_NAME_RE.test(n)).join("|");
  const locals = new Map(); // local name -> row, for sign/verify gated on an import from node:crypto
  for (const { orig, local } of named) {
    if (!LOCAL_NAME_RE.test(local)) continue;
    if (orig === "sign") locals.set(local, SIGN_VERIFY[0]);
    else if (orig === "verify") locals.set(local, SIGN_VERIFY[1]);
    else if (ALIASABLE.has(orig) && local !== orig) {
      rows.push({ ...ALIASABLE.get(orig), re: new RegExp(String.raw`(?<![\w$.])${local.replace(/\$/g, "\\$")}\s*\(`, "g") });
    }
  }
  rows.push({ ...SIGN_VERIFY[0], re: new RegExp(String.raw`(?<![\w$.])(?:${ns})\s*\.\s*sign\s*\(`, "g") });
  rows.push({ ...SIGN_VERIFY[1], re: new RegExp(String.raw`(?<![\w$.])(?:${ns})\s*\.\s*verify\s*\(`, "g") });
  for (const [local, row] of locals) rows.push({ ...row, re: new RegExp(String.raw`(?<![\w$.])${local.replace(/\$/g, "\\$")}\s*\(`, "g") });
  return rows;
}

function scanLines(source, file, crypto, withMentions) {
  const lines = source.split(/\r?\n/);
  const findings = [];
  const consumed = new Set();
  let ignored = 0;
  const prims = crypto ? [...PRIMITIVES.filter((p) => !UPGRADED_LEGACY.has(p.name)), ...cryptoPrimitivesFor(source)] : PRIMITIVES;
  lines.forEach((line, index) => {
    for (const prim of prims) {
      for (const match of line.matchAll(prim.re)) {
        if (/\bfunction\s+\w*$/.test(line.slice(0, match.index))) continue;
        const from = match.index + match[0].length;
        let results;
        if (prim.scope === "crypto") {
          results = resolveCrypto(prim, lines, index, from, consumed);
        } else {
          const text = windowText(lines, index, from);
          if (prim.kind === "required" && !LITERAL_HASH_RE.test(text)) continue;
          const algorithm = resolveAlgorithm(prim.kind, text);
          results = [{ algorithm: crypto && algorithm === "n/a" ? prim.name : algorithm }];
        }
        if (isIgnored(lines, index)) {
          ignored += 1;
          continue;
        }
        for (const r of results) findings.push(makeFinding(file, index + 1, prim, r.algorithm, r.row));
      }
    }
  });
  if (!crypto) return { findings, mentions: [], ignored };
  lines.forEach((line, index) => {
    if (!consumed.has(index)) {
      for (const alg of jwtAlgsInText(line)) {
        if (isIgnored(lines, index)) ignored += 1;
        else findings.push(makeFinding(file, index + 1, { name: "jwt.alg", category: "signature" }, alg.toLowerCase()));
      }
    }
  });
  findings.sort((a, b) => a.line - b.line);
  const mentions = withMentions ? findMentions(lines, file, findings) : [];
  annotateDynamic(findings, mentions);
  return { findings, mentions, ignored };
}

/** Bare algorithm names (comment, header, constant) on lines that have no call finding. */
function findMentions(lines, file, findings) {
  const callLines = new Set(findings.map((f) => f.line));
  const mentions = [];
  lines.forEach((line, index) => {
    if (callLines.has(index + 1) || line.length > MAX_LINE_CHARS || isIgnored(lines, index)) return;
    const seen = new Set();
    for (const m of line.matchAll(MENTION_RE)) {
      const algorithm = m[0].toLowerCase();
      if (seen.has(algorithm)) continue;
      seen.add(algorithm);
      const row = classifyAlgorithm(algorithm);
      mentions.push({ file, line: index + 1, algorithm, family: row?.family ?? "unknown", quantum: quantumOf(row, algorithm) });
    }
  });
  return mentions;
}

/** A public-key call whose algorithm is hidden in a key object gets a `hint` when the file names exactly one. */
function annotateDynamic(findings, mentions) {
  const named = new Set([...mentions, ...findings.filter((f) => f.algorithm !== "dynamic")].filter((x) => x.family === "public-key").map((x) => x.algorithm));
  if (named.size !== 1) return;
  const [only] = named;
  for (const f of findings) if (f.algorithm === "dynamic" && f.family === "public-key") f.hint = only;
}

/** Pure: scan source text, return findings (1-based lines) and the ignored count. Hash scope only. */
export function scanSourceDetailed(source, file = "<input>") {
  const { findings, ignored } = scanLines(source, file, false, false);
  return { findings, ignored };
}

/** Pure: like scanSourceDetailed but returns only the findings. */
export function scanSource(source, file = "<input>") {
  return scanSourceDetailed(source, file).findings;
}

/**
 * Pure: the whole crypto scope (hashes, signatures, encryption, key exchange, KDFs).
 * Returns call-site `findings`, bare-name `mentions`, and the ignored count.
 */
export function scanCrypto(source, file = "<input>", { mentions = true } = {}) {
  return scanLines(source, file, true, mentions);
}

export function toPosix(p) {
  return p.split(path.sep).join("/");
}

function* walk(dir, report) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch (err) {
    report.errors.push({ file: dir, message: `cannot read directory: ${err.message}` });
    return;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      report.skipped.push({ file: full, reason: "symlink not followed" });
    } else if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(full, report);
    } else if (entry.isFile() && EXTENSIONS.has(path.extname(entry.name))) {
      yield full;
    }
  }
}

function scanOneFile(full, cwd, report, opts) {
  const rel = toPosix(path.relative(cwd, full));
  try {
    const size = statSync(full).size;
    if (size > MAX_FILE_BYTES) {
      report.skipped.push({ file: rel, reason: `over ${MAX_FILE_BYTES} bytes (${size})` });
      return;
    }
    const source = readFileSync(full, "utf8");
    if (opts.crypto) {
      // Extra guards for the wider scope only, so hash-only runs behave exactly as before.
      const reason = unscannableReason(source);
      if (reason) {
        report.skipped.push({ file: rel, reason });
        return;
      }
    }
    report.filesScanned += 1;
    const result = opts.crypto ? scanCrypto(source, rel, { mentions: opts.mentions }) : scanSourceDetailed(source, rel);
    report.findings.push(...result.findings);
    report.mentions.push(...(result.mentions ?? []));
    report.ignored += result.ignored;
  } catch (err) {
    report.errors.push({ file: rel, message: err.message });
  }
}

/** Binary (NUL byte) or minified/bundled (one enormous line) input is not worth line-scanning. */
function unscannableReason(source) {
  if (source.includes("\0")) return "binary (NUL byte)";
  let longest = 0;
  let start = 0;
  for (let i = source.indexOf("\n"); ; i = source.indexOf("\n", start)) {
    const end = i === -1 ? source.length : i;
    longest = Math.max(longest, end - start);
    if (i === -1) break;
    start = i + 1;
  }
  return longest > MAX_LINE_CHARS ? `minified or bundled (line of ${longest} chars)` : null;
}

/**
 * Walk roots (relative to cwd) and scan every eligible file. Throws past MAX_FILES.
 * `crypto: true` widens the scan from hash primitives to every family in the table.
 */
export function scanRoots(roots, { cwd = process.cwd(), crypto = false, mentions = true } = {}) {
  const report = { findings: [], mentions: [], filesScanned: 0, ignored: 0, skipped: [], errors: [] };
  let seen = 0;
  for (const root of roots) {
    const abs = path.resolve(cwd, root);
    let stat;
    try {
      stat = lstatSync(abs);
    } catch (err) {
      report.errors.push({ file: toPosix(root), message: `cannot read root: ${err.message}` });
      continue;
    }
    const files = stat.isDirectory() ? walk(abs, report) : [abs];
    for (const full of files) {
      seen += 1;
      if (seen > MAX_FILES) throw new Error(`more than ${MAX_FILES} files under the given roots; narrow the roots`);
      scanOneFile(full, cwd, report, { crypto, mentions });
    }
  }
  return report;
}

function countBy(findings, key) {
  const counts = {};
  for (const f of findings) counts[f[key]] = (counts[f[key]] ?? 0) + 1;
  return Object.fromEntries(Object.entries(counts).sort(([a], [b]) => a.localeCompare(b)));
}

export function summarise(report) {
  return {
    filesScanned: report.filesScanned,
    total: report.findings.length,
    ignored: report.ignored,
    byAlgorithm: countBy(report.findings, "algorithm"),
    byPrimitive: countBy(report.findings, "primitive"),
    byFamily: countBy(report.findings, "family"),
    byCategory: countBy(report.findings, "category"),
    byQuantum: countBy(report.findings, "quantum"),
    mentions: (report.mentions ?? []).length,
    skipped: report.skipped.length,
    errors: report.errors.length,
  };
}
