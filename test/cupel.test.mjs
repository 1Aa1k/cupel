import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanSource, scanCrypto, scanRoots, classifyAlgorithm, MAX_FILE_BYTES } from "../src/scan.mjs";
import { main } from "../src/cli.mjs";

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures");

let dir;
beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), "cupel-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function write(rel, body) {
  const full = path.join(dir, rel);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, body);
}

function run(args, cwd = dir) {
  const out = [];
  const err = [];
  const code = main(args, { cwd, out: (s) => out.push(s), err: (s) => err.push(s) });
  return { code, out: out.join("\n"), err: err.join("\n") };
}

const subset = (actual, expected) => {
  for (const [k, v] of Object.entries(expected)) assert.equal(actual[k], v, `field ${k}`);
};

describe("primitive detection (hash scope)", () => {
  const cases = [
    ["createHash", 'const h = crypto.createHash("sha256");', "createHash", "sha256"],
    ["createHmac", "const h = createHmac('SHA-1', key);", "createHmac", "sha1"],
    ["subtle.digest", 'await crypto.subtle.digest("SHA-256", data);', "subtle.digest", "sha256"],
    ["subtle.digest object form", 'await subtle.digest({ name: "sha-512" }, d);', "subtle.digest", "sha512"],
    ["subtle.importKey hash on next line", 'await subtle.importKey("raw", k,\n  { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);', "subtle.importKey", "sha256"],
    ["subtle.sign with hash on line", 'subtle.sign({ name: "HMAC", hash: "sha-384" }, key, d);', "subtle.sign", "sha384"],
    ["subtle.verify with hash on line", 'subtle.verify({ name: "HMAC", hash: "SHA-256" }, key, s, d);', "subtle.verify", "sha256"],
    ["subtle.deriveBits literal hash", 'await subtle.deriveBits(\n  // note\n  { name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256);', "subtle.deriveBits", "sha256"],
    ["pbkdf2Sync", 'pbkdf2Sync(pw, salt, 1000, 32, "sha256");', "pbkdf2", "sha256"],
    ["pbkdf2", 'crypto.pbkdf2(pw, salt, 1000, 32, "sha512", cb);', "pbkdf2", "sha512"],
    ["hkdfSync", 'hkdfSync("sha256", ikm, salt, info, 32);', "hkdf", "sha256"],
    ["scryptSync", "scryptSync(pw, salt, 64);", "scrypt", "n/a"],
  ];
  for (const [name, code, primitive, algorithm] of cases) {
    it(`finds ${name} with its line and normalised algorithm`, () => {
      const found = scanSource(`// header\n${code}\n`, "x.ts");
      assert.equal(found.length, 1);
      subset(found[0], { file: "x.ts", line: 2, primitive, algorithm });
    });
  }

  it("treats SHA-256, sha256 and sha-256 as one algorithm name", () => {
    const src = 'createHash("SHA-256");\ncreateHash("sha256");\ncreateHash("sha-256");';
    assert.deepEqual([...new Set(scanSource(src).map((f) => f.algorithm))], ["sha256"]);
  });

  it("reports dynamic when the algorithm is not a string literal", () => {
    const src = "createHash(alg);\ncreateHmac(`sha${bits}`, k);\npbkdf2Sync(a, b, 1, 2, digest);";
    assert.deepEqual(scanSource(src).map((f) => f.algorithm), ["dynamic", "dynamic", "dynamic"]);
  });

  it("reports dynamic for deriveBits and deriveKey with a non-literal hash", () => {
    const src = "subtle.deriveBits({ name: 'PBKDF2', hash }, key, 256);\nsubtle.deriveKey({ name: 'PBKDF2', hash: h }, k, a, true, u);";
    assert.deepEqual(scanSource(src).map((f) => [f.primitive, f.algorithm]), [
      ["subtle.deriveBits", "dynamic"],
      ["subtle.deriveKey", "dynamic"],
    ]);
  });

  it("does not report timingSafeEqual or subtle calls with no hash name", () => {
    assert.deepEqual(scanSource("timingSafeEqual(a, b);\nsubtle.sign('ECDSA', key, data);"), []);
  });
});

describe("check mode", () => {
  const direct = 'import { createHash } from "node:crypto";\nexport const h = createHash("sha256");\n';

  it("fails on a call outside an allowed dir", () => {
    write("src/app/page.ts", direct);
    const r = run(["--check", "--allow", "src/lib/crypto", "src"]);
    assert.equal(r.code, 1);
    assert.match(r.out, /src\/app\/page\.ts:2 {2}createHash {2}sha256/);
  });

  it("passes for the same line inside the allowed dir", () => {
    write("src/lib/crypto/node.ts", direct);
    const r = run(["--check", "--allow", "src/lib/crypto", "src"]);
    assert.equal(r.code, 0);
    assert.match(r.out, /pass/);
  });

  it("reads allowed dirs from cupel.config.json", () => {
    write("src/lib/crypto/node.ts", direct);
    write("cupel.config.json", JSON.stringify({ allowDirs: ["src/lib/crypto"] }));
    assert.equal(run(["--check", "src"]).code, 0);
    write("src/other.ts", direct);
    assert.equal(run(["--check", "src"]).code, 1);
  });

  it("flags any call site when nothing is allowed", () => {
    write("src/a.ts", direct);
    assert.equal(run(["--check", "src"]).code, 1);
  });

  it("exempts exactly the file named by --allow-file", () => {
    write("src/a.ts", direct);
    write("src/b.ts", direct);
    const r = run(["--check", "--allow-file", "src/a.ts", "src"]);
    assert.equal(r.code, 1);
    assert.match(r.out, /src\/b\.ts:2/);
    assert.doesNotMatch(r.out, /src\/a\.ts/);
  });

  it("exempts only the named line with --allow-file path:line", () => {
    write("src/a.ts", 'createHash("sha256");\ncreateHash("sha256");\n');
    const r = run(["--check", "--allow-file", "src/a.ts:1", "src"]);
    assert.equal(r.code, 1);
    assert.match(r.out, /src\/a\.ts:2/);
    assert.doesNotMatch(r.out, /src\/a\.ts:1 /);
  });

  it("flags SHA-1 and leaves SHA-256 alone under --forbid sha1", () => {
    write("src/a.ts", 'createHash("sha1");\ncreateHash("sha256");\n');
    const r = run(["--check", "--forbid", "sha1", "src"]);
    assert.equal(r.code, 1);
    assert.match(r.out, /src\/a\.ts:1 {2}createHash {2}sha1/);
    assert.doesNotMatch(r.out, /src\/a\.ts:2/);
  });

  it("exits 2 with usage on a bad flag", () => {
    const r = run(["--nope"]);
    assert.equal(r.code, 2);
    assert.match(r.err, /Usage:/);
  });

  it("exits 2 on a malformed config file", () => {
    write("cupel.config.json", "{ not json");
    assert.equal(run(["--check"]).code, 2);
  });
});

describe("ignore marker", () => {
  it("skips a call when the marker is on the same line", () => {
    assert.deepEqual(scanSource('createHash("sha256"); // cupel: ignore'), []);
  });

  it("skips a call when the marker is on the line directly above", () => {
    const src = '// cupel: ignore\ncreateHash("sha256");\ncreateHash("sha256");';
    assert.deepEqual(scanSource(src).map((f) => f.line), [3]);
  });

  it("counts skipped call sites as ignored in the summary and JSON", () => {
    write("src/a.ts", '// cupel: ignore\ncreateHash("sha256");\ncreateHmac("sha1", k); // cupel: ignore\n\ncreateHash("sha1");\n');
    assert.match(run(["src"]).out, /Ignored \(cupel: ignore\): 2/);
    const json = JSON.parse(run(["--json", "src"]).out);
    assert.equal(json.summary.ignored, 2);
    assert.equal(json.summary.total, 1);
  });
});

describe("bounds", () => {
  it("reports an oversized file as skipped instead of scanning it silently", () => {
    write("src/big.ts", `createHash("sha256");\n${"x".repeat(MAX_FILE_BYTES + 1)}`);
    const report = scanRoots(["src"], { cwd: dir });
    assert.deepEqual(report.findings, []);
    assert.equal(report.skipped.length, 1);
    assert.equal(report.skipped[0].file, "src/big.ts");
    assert.match(run(["src"]).out, /skipped src\/big\.ts/);
  });

  it("skips node_modules", () => {
    write("src/node_modules/x.ts", 'createHash("sha256");');
    assert.equal(scanRoots(["src"], { cwd: dir }).filesScanned, 0);
  });
});

const calls = (src) => scanCrypto(src, "x.ts").findings.map((f) => [f.primitive, f.algorithm, f.family, f.category]);

describe("crypto scope: positive fixtures per family", () => {
  const cases = [
    ["createSign", 'const s = crypto.createSign("RSA-SHA256");', "createSign", "rsa-sha256", "public-key", "signature"],
    ["createVerify", 'createVerify("sha256").update(d);', "createVerify", "sha256", "public-key", "signature"],
    ["node crypto.sign", 'import crypto from "node:crypto";\ncrypto.sign(null, data, key);', "crypto.sign", "dynamic", "public-key", "signature"],
    ["aliased verify import", 'import { verify as cryptoVerify } from "node:crypto";\ncryptoVerify(null, d, key, sig);', "crypto.verify", "dynamic", "public-key", "signature"],
    ["require-destructured sign", 'const { sign } = require("crypto");\nsign("sha256", d, k);', "crypto.sign", "sha256", "public-key", "signature"],
    ["generateKeyPairSync ed25519", 'generateKeyPairSync("ed25519");', "generateKeyPair", "ed25519", "public-key", "signature"],
    ["generateKeyPair rsa", 'generateKeyPair("rsa", { modulusLength: 2048 }, cb);', "generateKeyPair", "rsa", "public-key", "key-generation"],
    ["generateKeyPair x25519", 'generateKeyPairSync("x25519");', "generateKeyPair", "x25519", "public-key", "key-exchange"],
    ["subtle.sign ECDSA", 'await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, d);', "subtle.sign", "ecdsa", "public-key", "signature"],
    ["subtle.verify RSA-PSS", 'subtle.verify({ name: "RSA-PSS", saltLength: 32 }, k, s, d);', "subtle.verify", "rsa-pss", "public-key", "signature"],
    ["subtle.generateKey RSASSA", 'subtle.generateKey(\n  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, hash: "SHA-256" },\n  true, ["sign"]);', "subtle.generateKey", "rsassa-pkcs1-v1_5", "public-key", "signature"],
    ["subtle.importKey Ed25519", 'subtle.importKey("raw", k, "Ed25519", false, ["verify"]);', "subtle.importKey", "ed25519", "public-key", "signature"],
    ["subtle.generateKey ECDH", 'subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);', "subtle.generateKey", "ecdh", "public-key", "key-exchange"],
    ["jose SignJWT", 'await new SignJWT(p)\n  .setProtectedHeader({ alg: "ES256" })\n  .sign(key);', "jwt.sign", "es256", "public-key", "signature"],
    ["jose jwtVerify algorithms", 'await jwtVerify(t, key, { algorithms: ["RS256", "PS256"] });', "jwt.verify", "rs256", "public-key", "signature"],
    ["jsonwebtoken sign HS256", 'jwt.sign(payload, secret, { algorithm: "HS256" });', "jwt.sign", "hs256", "hash", "signature"],
    ["jsonwebtoken EdDSA", 'jsonwebtoken.verify(t, k, { algorithms: ["EdDSA"] });', "jwt.verify", "eddsa", "public-key", "signature"],
    ["createCipheriv", 'createCipheriv("aes-256-gcm", key, iv);', "createCipheriv", "aes-256-gcm", "symmetric", "encryption"],
    ["createDecipheriv chacha", 'crypto.createDecipheriv("chacha20-poly1305", k, iv, { authTagLength: 16 });', "createDecipheriv", "chacha20-poly1305", "symmetric", "encryption"],
    ["createCipheriv cbc", "createCipheriv('AES-128-CBC', k, iv);", "createCipheriv", "aes-128-cbc", "symmetric", "encryption"],
    ["subtle.encrypt AES-GCM", 'subtle.encrypt({ name: "AES-GCM", iv }, key, data);', "subtle.encrypt", "aes-gcm", "symmetric", "encryption"],
    ["subtle.decrypt AES-CBC", 'subtle.decrypt({ name: "AES-CBC", iv }, key, data);', "subtle.decrypt", "aes-cbc", "symmetric", "encryption"],
    ["subtle.encrypt RSA-OAEP", 'subtle.encrypt({ name: "RSA-OAEP" }, pub, data);', "subtle.encrypt", "rsa-oaep", "public-key", "encryption"],
    ["publicEncrypt", "publicEncrypt(pubKey, buf);", "publicEncrypt", "rsa", "public-key", "encryption"],
    ["privateDecrypt", "crypto.privateDecrypt({ key, padding }, buf);", "publicEncrypt", "rsa", "public-key", "encryption"],
    ["createECDH", 'createECDH("prime256v1");', "createECDH", "prime256v1", "public-key", "key-exchange"],
    ["diffieHellman", "diffieHellman({ privateKey, publicKey });", "diffieHellman", "dynamic", "public-key", "key-exchange"],
    ["scrypt", "scryptSync(pw, salt, 64);", "scrypt", "scrypt", "kdf", "key-derivation"],
    ["pbkdf2", 'pbkdf2Sync(pw, salt, 1000, 32, "sha256");', "pbkdf2", "sha256", "kdf", "key-derivation"],
    ["hkdf", 'hkdfSync("sha256", ikm, salt, info, 32);', "hkdf", "sha256", "kdf", "key-derivation"],
    ["argon2", "await argon2.hash(password);", "argon2", "argon2", "kdf", "key-derivation"],
    ["bcrypt", "await bcrypt.hash(password, 12);", "bcrypt", "bcrypt", "kdf", "key-derivation"],
    ["subtle.deriveBits PBKDF2", 'subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, k, 256);', "subtle.deriveBits", "pbkdf2", "kdf", "key-derivation"],
    ["createHash stays a hash", 'createHash("sha3-256");', "createHash", "sha3-256", "hash", "hash"],
  ];
  for (const [name, code, primitive, algorithm, family, category] of cases) {
    it(`labels ${name} with algorithm, family and category`, () => {
      const found = scanCrypto(`// header\n${code}\n`, "x.ts", { mentions: false }).findings;
      subset(found[0], { file: "x.ts", primitive, algorithm, family, category });
    });
  }

  it("reports dynamic when the algorithm is a variable or a template", () => {
    const src = "createCipheriv(ALGO, k, iv);\ncreateSign(alg);\ncreateCipheriv(`aes-${bits}-gcm`, k, iv);\nsubtle.encrypt(params, key, d);";
    assert.deepEqual(scanCrypto(src).findings.map((f) => f.algorithm), ["dynamic", "dynamic", "dynamic", "dynamic"]);
  });

  it("hints the one public-key algorithm a file names when crypto.verify hides it", () => {
    const src = 'import { verify } from "crypto";\nconst PREFIX = "ed25519 key";\nverify(null, d, key, sig);';
    const r = scanCrypto(src);
    subset(r.findings[0], { algorithm: "dynamic", hint: "ed25519" });
    assert.deepEqual(r.mentions.map((m) => m.algorithm), ["ed25519"]);
  });

  it("does not hint when the file names two different public-key algorithms", () => {
    const src = 'import { verify } from "crypto";\n// ed25519 or rsa\nverify(null, d, key, sig);';
    assert.equal(scanCrypto(src).findings[0].hint, undefined);
  });

  it("keeps a multi-line call to its own arguments instead of the next statement's", () => {
    const src = "subtle.sign(\n  alg,\n  key,\n  data);\nsubtle.verify({ name: 'RSA-PSS' }, k, s, d);";
    assert.deepEqual(calls(src), [
      ["subtle.sign", "dynamic", "unknown", "signature"],
      ["subtle.verify", "rsa-pss", "public-key", "signature"],
    ]);
  });
});

describe("crypto scope: no false hits", () => {
  const cases = [
    ["the word sign in a comment", "// we sign the payload and verify it later\n/* sign(data) is done by the vendor */"],
    ["a UI component named createSignature", "export function createSignature(canvas) { return canvas.toDataURL(); }\nconst s = createSignature(el);"],
    ["rsa inside a longer identifier", "const parsable = traversal(universalRsaKey);\nconst arsa = 1; // Mersa, bursary"],
    ["jwt.sign on an unrelated object", "const token = tokens.sign(user);\nsigner.verify(token);"],
    ["bare sign/verify with no node:crypto import", "sign(null, data, key);\nverify(a, b);"],
    ["a function definition named verify", 'import { createHash } from "node:crypto";\nfunction verify(a, b) { return a === b; }'],
    ["Cipher-like names", "const c = createCipherSuite();\nconst d = decipherText(x);"],
    ["alg with a non-JWT value", 'const cfg = { alg: "md5-ish", algorithm: "round-robin" };'],
    ["aes inside an identifier", "const aesthetic = ['aesop', 'gaes'];"],
    ["lowercase jwt alg word as prose", 'const note = "set alg to hs256 someday";'],
  ];
  for (const [name, src] of cases) {
    it(`finds nothing for ${name}`, () => {
      const r = scanCrypto(src, "x.ts");
      assert.deepEqual(r.findings, []);
      assert.deepEqual(r.mentions, []);
    });
  }

  it("does not turn the hash-only scan into the wide scan", () => {
    assert.deepEqual(scanSource('createCipheriv("aes-256-gcm", k, iv);\ncreateSign("sha256");'), []);
  });

  it("honours the ignore marker on wide-scope calls and counts it", () => {
    const r = scanCrypto('// cupel: ignore\ncreateCipheriv("aes-256-gcm", k, iv);\ncreateCipheriv("aes-128-cbc", k, iv);');
    assert.deepEqual(r.findings.map((f) => f.line), [3]);
    assert.equal(r.ignored, 1);
  });

  it("classifies algorithms into the four families", () => {
    const fam = (a) => classifyAlgorithm(a)?.family;
    assert.deepEqual(["RSA-OAEP", "ES256", "Ed25519", "ECDH", "X25519"].map(fam), Array(5).fill("public-key"));
    assert.deepEqual(["AES-GCM", "SHA-256", "argon2id"].map(fam), ["symmetric", "hash", "kdf"]);
  });
});

describe("CLI on an inline tree", () => {
  const files = () => {
    write("src/a.ts", 'import { createCipheriv, verify } from "node:crypto";\ncreateCipheriv("aes-256-gcm", k, iv);\n// ed25519 only\nverify(null, d, key, sig);\ncreateHash("sha1");\n');
    write("src/route.ts", '// ed25519 signature header\nconst h = req.headers.get("x-signature-ed25519");\n');
  };

  it("leaves the plain run hash-only", () => {
    files();
    const r = run(["src"]);
    assert.match(r.out, /createHash/);
    assert.doesNotMatch(r.out, /createCipheriv/);
  });

  it("prints counts per family, then file:line, then mentions with --report", () => {
    files();
    const r = run(["--report", "src"]);
    assert.equal(r.code, 0);
    assert.match(r.out, /By risk family:\n {2}public-key: 1\n {2}symmetric: 1\n {2}hash: 1/);
    assert.ok(r.out.includes("src/a.ts:2  createCipheriv  aes-256-gcm  [encryption]"));
    assert.ok(r.out.includes("src/a.ts:4  crypto.verify  dynamic  [signature]  (file names ed25519)"));
    assert.ok(r.out.includes("src/route.ts:2  ed25519  [public-key]"));
  });

  it("emits the wide scan as JSON, mentions optional", () => {
    files();
    const j = JSON.parse(run(["--json", "--crypto", "src"]).out);
    subset(j.summary.byFamily, { "public-key": 1, symmetric: 1, hash: 1 });
    assert.equal(j.summary.mentions, 3);
    assert.deepEqual(JSON.parse(run(["--json", "--crypto", "--no-mentions", "src"]).out).mentions, []);
  });

  it("--forbid-family narrows --check to that family and respects allowances", () => {
    files();
    const bad = run(["--check", "--forbid-family", "public-key", "src"]);
    assert.equal(bad.code, 1);
    assert.ok(bad.out.includes("src/a.ts:4  crypto.verify"));
    assert.doesNotMatch(bad.out, /createCipheriv/);
    assert.equal(run(["--check", "--forbid-family", "public-key", "--allow-file", "src/a.ts", "src"]).code, 0);
    assert.equal(run(["--check", "--forbid-family", "kdf", "src"]).code, 0);
  });

  it("exits 2 on an unknown family", () => {
    assert.equal(run(["--check", "--forbid-family", "post-quantum"]).code, 2);
  });
});

describe("bundled fixtures (test/fixtures)", () => {
  const rep = () => JSON.parse(run(["--json", "--crypto"], FIXTURES).out);

  it("finds one call site family each, and the helper call", () => {
    const j = rep();
    assert.equal(j.summary.total, 6);
    subset(j.summary.byFamily, { "public-key": 2, symmetric: 1, hash: 2, kdf: 1 });
  });

  it("treats the comment-only file as a mention, not a call", () => {
    const j = rep();
    assert.ok(!j.findings.some((f) => f.file === "src/app/notes.ts"));
    assert.deepEqual(j.mentions.filter((m) => m.file === "src/app/notes.ts").map((m) => m.algorithm), ["ed25519", "rsa"]);
  });

  it("--check uses the fixture config: only calls outside src/crypto fail", () => {
    const r = run(["--check"], FIXTURES);
    assert.equal(r.code, 1);
    assert.doesNotMatch(r.out, /src\/crypto\/helper\.ts/);
    assert.match(r.out, /src\/app\/digest\.ts:3/);
    assert.equal((r.out.match(/^src\//gm) ?? []).length, 5);
  });

  it("--check passes when every directory is allowed", () => {
    assert.equal(run(["--check", "--allow", "src"], FIXTURES).code, 0);
  });
});

describe("--forbid-rsa", () => {
  const rsaCases = [
    ["rsa-sha256 createSign", 'import { createSign } from "node:crypto";\ncreateSign("RSA-SHA256");'],
    ["RS256 jwt alg", 'import jwt from "jsonwebtoken";\njwt.sign(payload, key, { algorithm: "RS256" });'],
    ["PS256 jwt alg", 'import jwt from "jsonwebtoken";\njwt.sign(payload, key, { algorithm: "PS256" });'],
    ["publicEncrypt", 'import { publicEncrypt } from "node:crypto";\npublicEncrypt(key, buf);'],
    ["privateDecrypt", 'import { privateDecrypt } from "node:crypto";\nprivateDecrypt(key, buf);'],
    ["rsa-oaep", 'await crypto.subtle.importKey("jwk", jwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);'],
    ["generateKeyPair('rsa')", 'import { generateKeyPair } from "node:crypto";\ngenerateKeyPair("rsa", { modulusLength: 2048 }, cb);'],
  ];
  for (const [name, src] of rsaCases) {
    it(`fails on ${name}`, () => {
      write("a.ts", src);
      const r = run(["--check", "--forbid-rsa"]);
      assert.equal(r.code, 1, r.out);
      assert.match(r.out, /a\.ts:/);
    });
  }

  const okCases = [
    ["ed25519", 'import { generateKeyPair } from "node:crypto";\ngenerateKeyPair("ed25519", {}, cb);'],
    ["sha256", 'import { createHash } from "node:crypto";\ncreateHash("sha256");'],
    ["aes-256-gcm", 'import { createCipheriv } from "node:crypto";\ncreateCipheriv("aes-256-gcm", key, iv);'],
  ];
  for (const [name, src] of okCases) {
    it(`passes on ${name}`, () => {
      write("a.ts", src);
      assert.equal(run(["--check", "--forbid-rsa"]).code, 0);
    });
  }

  it("--forbid rsa alone misses rsa-sha256 (the gap this flag closes)", () => {
    write("a.ts", 'createSign("RSA-SHA256");');
    assert.equal(run(["--check", "--forbid", "rsa"]).code, 0);
    assert.equal(run(["--check", "--forbid-rsa"]).code, 1);
  });

  it("ORs with --forbid and --forbid-family", () => {
    write("a.ts", 'createHash("sha1");');
    write("b.ts", 'createSign("RSA-SHA256");');
    write("c.ts", 'createCipheriv("aes-256-gcm", k, iv);');
    const r = run(["--check", "--forbid-rsa", "--forbid", "sha1"]);
    assert.equal(r.code, 1);
    assert.match(r.out, /a\.ts/);
    assert.match(r.out, /b\.ts/);
    assert.doesNotMatch(r.out, /c\.ts/);
    assert.match(run(["--check", "--forbid-rsa", "--forbid-family", "symmetric"]).out, /c\.ts/);
  });

  it("honours allowances", () => {
    write("src/crypto/h.ts", 'createSign("RSA-SHA256");');
    assert.equal(run(["--check", "--forbid-rsa", "--allow", "src/crypto"]).code, 0);
  });

  it('reads "forbidRsa": true from the config file', () => {
    write("a.ts", 'createSign("RS256");\ncreateHash("sha256");');
    write("cupel.config.json", JSON.stringify({ forbidRsa: true }));
    const r = run(["--check"]);
    assert.equal(r.code, 1);
    assert.equal((r.out.match(/^a\.ts/gm) ?? []).length, 1);
  });

  it("rejects a non-boolean forbidRsa in config", () => {
    write("cupel.config.json", JSON.stringify({ forbidRsa: "yes" }));
    assert.equal(run(["--check"]).code, 2);
  });

  it("on the bundled fixtures flags only the RSA call site", () => {
    const r = run(["--check", "--forbid-rsa"], FIXTURES);
    assert.equal(r.code, 1);
    assert.equal(r.out.trim().split("\n").length, 1);
    assert.match(r.out, /src\/app\/signing\.ts:6/);
  });
});

describe("untrusted input", () => {
  it("skips a minified bundle and a binary file instead of scanning them", () => {
    write("src/min.ts", `createCipheriv("aes-256-gcm",k,iv);${"x".repeat(25000)}`);
    write("src/bin.ts", 'createCipheriv("aes-256-gcm",k,iv);\0\0');
    const report = scanRoots(["src"], { cwd: dir, crypto: true });
    assert.deepEqual(report.findings, []);
    const reasons = report.skipped.map((s) => s.reason);
    assert.equal(reasons.length, 2);
    assert.ok(reasons.some((r) => r.includes("binary")) && reasons.some((r) => r.includes("minified")));
  });

  it("survives pathological input without hanging", () => {
    const src = `${"createCipheriv(".repeat(2000)}\n${"import { " + "a as ".repeat(3000)} from "crypto";`;
    const t = Date.now();
    scanCrypto(src, "evil.ts");
    assert.ok(Date.now() - t < 2000);
  });
});
