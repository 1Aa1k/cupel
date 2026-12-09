/** JavaScript / TypeScript rules: node:crypto, Web Crypto, jose / jsonwebtoken. */
import { classifyAlgorithm, canonicalLiteral, normaliseAlgorithm, JWT_ALG } from "../table.mjs";
import {
  LOOKAHEAD_LINES, LITERAL_HASH_RE, ANCHORED_LITERAL_RE, isIgnored, makeFinding,
  callArgs, resolveArgsLiteral, findMentions, annotateDynamic,
} from "./common.mjs";

export const JS_EXTENSIONS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"];
const HASH_KEY_RE = /\bhash\s*:\s*(["'`])([^"'`$\n]+)\1/;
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
const LOCAL_NAME_RE = /^[\w$]+$/;
const JWT_ALG_LINE_RE = new RegExp(String.raw`\b(?:alg|algorithm)\s*:\s*(["'])(${JWT_ALG})\1`, "g");
const JWT_ALGS_ARRAY_RE = /\balgorithms\s*:\s*\[([^\]]{0,300})\]/g;
const JWT_ALG_ITEM_RE = new RegExp(String.raw`(["'])(${JWT_ALG})\1`, "g");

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

export function scanJs(source, file, crypto, withMentions) {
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
