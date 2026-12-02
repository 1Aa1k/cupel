import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFixture, find, scanCrypto, scanSource } from "./langs.helpers.mjs";

const NAME = "crypto_demo.go";
const { findings, ignored } = scanFixture(NAME);
const one = (line) => find(findings, line)[0];

test("go: fixed-digest packages resolve to the digest and quantum status", () => {
  assert.equal(one(24).algorithm, "sha256");
  assert.equal(one(24).quantum, "safe");
  assert.equal(one(25).quantum, "weak");
  assert.equal(one(26).algorithm, "md5");
});

test("go: sha512 variants name the real digest, not sha512", () => {
  assert.equal(one(27).algorithm, "sha384");
  assert.equal(one(28).algorithm, "sha512/256");
  assert.equal(one(28).quantum, "safe");
});

test("go: hmac.New reads the hash constructor passed first", () => {
  assert.equal(one(29).algorithm, "sha256");
});

test("go: rsa, ecdsa, ed25519 and ecdh are public-key and quantum vulnerable", () => {
  for (const line of [30, 31, 32, 33]) assert.equal(one(line).family, "public-key");
  assert.equal(find(findings, 31, "ecdsa")[0].algorithm, "ecdsa");
  assert.equal(find(findings, 31, "elliptic")[0].algorithm, "p-256");
  assert.equal(one(33).algorithm, "x25519");
  assert.equal(one(30).quantum, "vulnerable");
});

test("go: crypto/mlkem is public-key and quantum safe", () => {
  assert.equal(one(34).algorithm, "ml-kem-768");
  assert.equal(one(34).quantum, "safe");
});

test("go: aes.NewCipher, cipher.NewGCM and chacha20poly1305 are symmetric", () => {
  assert.equal(one(35).family, "symmetric");
  assert.equal(one(36).algorithm, "aes-gcm");
  assert.equal(one(37).algorithm, "chacha20-poly1305");
});

test("go: x/crypto argon2, scrypt and pbkdf2 are KDFs", () => {
  assert.equal(one(38).algorithm, "argon2id");
  assert.equal(one(39).algorithm, "scrypt");
  assert.equal(one(40).algorithm, "sha256");
  assert.equal(one(40).family, "kdf");
});

test("go: golang-jwt signing methods give the JWT algorithm", () => {
  assert.equal(one(41).algorithm, "rs256");
  assert.equal(one(41).quantum, "vulnerable");
});

test("go: the ignore marker silences a call and is counted", () => {
  assert.equal(find(findings, 42).length, 0);
  assert.equal(ignored, 1);
});

test("go: a plain scan finds hashes and KDFs only", () => {
  const plain = scanFixture(NAME, { crypto: false }).findings;
  assert.ok(plain.some((f) => f.algorithm === "md5"));
  assert.ok(plain.some((f) => f.primitive === "argon2"));
  assert.ok(!plain.some((f) => f.family === "public-key"));
});

test("go: a shake hash is reported as shake, not mistaken for a fixed digest", () => {
  const r = scanCrypto("h := sha3.NewShake128()\n", "x.go");
  assert.equal(r.findings[0].algorithm, "shake");
});

test("go: .go extension selects go rules", () => {
  assert.equal(scanSource("_ = md5.Sum(b)\n", "a.go").length, 1);
  assert.equal(scanSource("_ = md5.Sum(b)\n", "a.ts").length, 0);
});
