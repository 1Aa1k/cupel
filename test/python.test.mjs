import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFixture, find, scanCrypto, scanSource } from "./langs.helpers.mjs";

const NAME = "crypto_demo.py";
const { findings, mentions, ignored } = scanFixture(NAME);
const one = (line) => find(findings, line)[0];

test("python: hashlib constructors resolve to the digest and its quantum status", () => {
  assert.equal(one(13).algorithm, "sha256");
  assert.equal(one(13).quantum, "safe");
  assert.equal(one(14).quantum, "weak");
  assert.equal(one(16).algorithm, "sha3-256");
});

test("python: hashlib.new reads the digest from its string argument", () => {
  assert.equal(one(15).algorithm, "sha1");
  assert.equal(one(15).quantum, "weak");
});

test("python: hmac names the digest passed as the third argument", () => {
  assert.equal(one(17).algorithm, "sha256");
});

test("python: cryptography key generation is public-key and quantum vulnerable", () => {
  assert.deepEqual([one(18).algorithm, one(18).family, one(18).quantum], ["rsa", "public-key", "vulnerable"]);
  assert.equal(one(19).algorithm, "secp256r1");
  assert.equal(one(20).algorithm, "ed25519");
  assert.equal(one(21).category, "key-exchange");
});

test("python: Cipher(algorithms.AES, modes.GCM) and AESGCM read as aes-gcm", () => {
  assert.equal(one(22).algorithm, "aes-gcm");
  assert.equal(one(23).algorithm, "aes-gcm");
});

test("python: KDF classes report the digest they are built on", () => {
  assert.equal(one(24).algorithm, "sha256");
  assert.equal(one(24).family, "kdf");
  assert.equal(one(25).algorithm, "scrypt");
  assert.equal(one(26).algorithm, "sha512");
});

test("python: PyJWT algorithm and algorithms= lists give one finding per algorithm", () => {
  assert.equal(one(27).algorithm, "rs256");
  assert.equal(one(27).quantum, "vulnerable");
  assert.deepEqual(find(findings, 28).map((f) => f.algorithm), ["es256", "hs256"]);
});

test("python: pycryptodome RSA, AES.new with MODE and Hash.new are found", () => {
  assert.equal(one(29).algorithm, "rsa");
  assert.equal(one(30).algorithm, "aes-gcm");
  assert.equal(one(31).algorithm, "sha256");
});

test("python: the ignore marker silences a call and is counted", () => {
  assert.equal(find(findings, 32).length, 0);
  assert.equal(ignored, 1);
});

test("python: a plain scan sees hashes and KDFs but not public-key calls", () => {
  const plain = scanFixture(NAME, { crypto: false }).findings;
  assert.ok(plain.some((f) => f.primitive === "hashlib.sha256"));
  assert.ok(plain.some((f) => f.primitive === "PBKDF2"));
  assert.ok(!plain.some((f) => f.family === "public-key"));
});

test("python: names only in an import line are mentions, not call sites", () => {
  assert.ok(mentions.some((m) => m.line === 3));
});

test("python: a dynamic hashlib.new argument reads dynamic", () => {
  const r = scanCrypto("import hashlib\nh = hashlib.new(name)\n", "x.py");
  assert.equal(r.findings[0].algorithm, "dynamic");
});

test("python: file extension selects the python rules, not the js ones", () => {
  assert.equal(scanSource('hashlib.md5(b"")\n', "a.py").length, 1);
  assert.equal(scanSource('hashlib.md5(b"")\n', "a.js").length, 0);
});

test("python: a call split across lines still finds its algorithm", () => {
  const r = scanCrypto('h = jwt.encode(\n    payload,\n    key,\n    algorithm="PS256",\n)\n', "x.py");
  assert.equal(r.findings[0].algorithm, "ps256");
});
