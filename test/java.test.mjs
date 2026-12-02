import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFixture, find, scanCrypto, scanSource } from "./langs.helpers.mjs";

const NAME = "CryptoDemo.java";
const { findings, ignored } = scanFixture(NAME);
const one = (line) => find(findings, line)[0];

test("java: MessageDigest.getInstance resolves the digest", () => {
  assert.equal(one(7).algorithm, "sha256");
  assert.equal(one(7).quantum, "safe");
  assert.equal(one(8).quantum, "weak");
});

test("java: Mac HmacSHA256 reports the underlying digest", () => {
  assert.equal(one(9).algorithm, "sha256");
  assert.equal(one(9).family, "hash");
});

test("java: Signature names read as the key algorithm", () => {
  assert.equal(one(10).algorithm, "rsa");
  assert.equal(one(11).algorithm, "ecdsa");
  assert.equal(one(12).algorithm, "ed25519");
  assert.equal(one(10).quantum, "vulnerable");
});

test("java: Cipher transformations split algorithm, mode and padding", () => {
  assert.equal(one(13).algorithm, "aes-gcm");
  assert.equal(one(14).algorithm, "rsa-oaep");
  assert.equal(one(14).family, "public-key");
  assert.equal(one(15).algorithm, "3des");
  assert.equal(one(15).quantum, "weak");
});

test("java: KeyPairGenerator and KeyAgreement are public-key", () => {
  assert.equal(one(16).algorithm, "rsa");
  assert.equal(one(17).algorithm, "ec");
  assert.equal(one(18).algorithm, "x25519");
  assert.equal(one(18).category, "key-exchange");
});

test("java: SecretKeyFactory PBKDF2 is a KDF over its digest", () => {
  assert.equal(one(19).family, "kdf");
  assert.equal(one(19).algorithm, "sha256");
});

test("java: a variable algorithm name reads dynamic", () => {
  assert.equal(one(20).algorithm, "dynamic");
});

test("java: jjwt SignatureAlgorithm and Jwts.SIG constants are found", () => {
  assert.equal(one(21).algorithm, "rs256");
  assert.equal(one(22).algorithm, "es384");
});

test("java: the ignore marker silences a call and is counted", () => {
  assert.equal(find(findings, 23).length, 0);
  assert.equal(ignored, 1);
});

test("java: a plain scan finds digests and KDFs only", () => {
  const plain = scanFixture(NAME, { crypto: false }).findings;
  assert.ok(plain.some((f) => f.primitive === "MessageDigest.getInstance"));
  assert.ok(!plain.some((f) => f.family === "public-key"));
});

test("java: .java extension selects java rules", () => {
  const src = 'MessageDigest.getInstance("MD5");\n';
  assert.equal(scanSource(src, "A.java").length, 1);
  assert.equal(scanSource(src, "a.ts").length, 0);
});

test("java: Cipher.getInstance with a bare algorithm name still classifies", () => {
  assert.equal(scanCrypto('Cipher.getInstance("RSA");\n', "A.java").findings[0].algorithm, "rsa");
});
