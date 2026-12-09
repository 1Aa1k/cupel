import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { scanCrypto, scanSource } from "../src/scan.mjs";
import { QUANTUM_BY_ID, quantumOf } from "../src/quantum.mjs";
import { classifyAlgorithm } from "../src/scan.mjs";
import { findViolations } from "../src/cli.mjs";
import { makeProject, SAMPLE } from "./helpers.mjs";

const label = (alg) => quantumOf(classifyAlgorithm(alg), alg);

describe("quantum label by algorithm name", () => {
  const cases = {
    vulnerable: ["rsa", "rsa-sha256", "rs256", "ps384", "es256", "eddsa", "ed25519", "x25519", "ecdh", "dh", "dsa", "ecdsa", "rsa-oaep", "p-256"],
    safe: ["sha256", "sha512", "sha3-256", "sha3-512", "blake2b", "hs256", "aes-256-gcm", "aes-192-cbc", "chacha20-poly1305", "scrypt", "argon2id", "pbkdf2", "hkdf", "ml-kem-768", "ml-dsa-65", "slh-dsa-sha2-128s", "kyber768", "dilithium3", "sphincs+"],
    weakened: ["aes-128-gcm", "aes-128-cbc", "sha224", "ripemd160"],
    weak: ["md5", "sha1", "des", "des-ede3-cbc", "rc4", "3des"],
    unknown: ["dynamic", "aes", "frobnicate"],
  };
  for (const [status, algs] of Object.entries(cases)) {
    for (const alg of algs) it(`labels ${alg} as ${status}`, () => assert.equal(label(alg), status));
  }

  it("keeps the table in one exported map covering every classification row", () => {
    for (const id of ["rsa", "ecdsa", "eddsa", "pqc", "aes", "hash", "kdf"]) assert.ok(id in QUANTUM_BY_ID, id);
  });
});

describe("quantum field on findings and mentions", () => {
  it("puts quantum on every call site, including the hash-only scan", () => {
    assert.equal(scanSource('createHash("sha1"); scrypt(p, s, 64, cb);').map((f) => f.quantum).join(), "weak,safe");
  });

  it("labels RSA publicEncrypt and JWT algorithms vulnerable and dynamic unknown", () => {
    const src = 'publicEncrypt(k, b);\njwt.sign(p, k, { algorithm: "RS256" });\ncreateHash(name);\njwt.sign(p, k, { algorithm: "HS256" });';
    assert.deepEqual(scanCrypto(src).findings.map((f) => f.quantum), ["vulnerable", "vulnerable", "unknown", "safe"]);
  });

  it("labels bare mentions", () => {
    const { mentions } = scanCrypto("// we moved off rsa, now ml-kem and aes-128-gcm");
    assert.deepEqual(Object.fromEntries(mentions.map((m) => [m.algorithm, m.quantum])), { rsa: "vulnerable", "ml-kem": "safe", "aes-128-gcm": "weakened" });
  });
});

describe("quantum in CLI output", () => {
  let p;
  beforeEach(() => {
    p = makeProject();
    p.write("src/a.ts", SAMPLE);
  });
  afterEach(() => p.cleanup());

  it("adds a By quantum status block to --report, worst first", () => {
    const { out } = p.run(["--report", "src"]);
    const block = out.slice(out.indexOf("By quantum status:"), out.indexOf("By quantum status:") + 120);
    assert.match(block, /By quantum status:\n {2}vulnerable: 2\n {2}weakened: 1\n {2}weak: 1\n {2}safe: 2\n {2}unknown: 1/);
  });

  it("includes quantum per finding and byQuantum in the summary of --json", () => {
    const j = JSON.parse(p.run(["--json", "--crypto", "src"]).out);
    assert.ok(j.findings.every((f) => typeof f.quantum === "string"));
    assert.equal(j.summary.byQuantum.vulnerable, 2);
  });

  it("fails --check --forbid-quantum-vulnerable only on vulnerable sites", () => {
    const r = p.run(["--check", "--forbid-quantum-vulnerable", "src"]);
    assert.equal(r.code, 1);
    assert.deepEqual(r.out.split("\n").map((l) => l.split(/\s+/)[1]), ["generateKeyPair", "createSign"]);
  });

  it("passes when nothing quantum-vulnerable remains", () => {
    p.write("src/a.ts", 'createHash("sha256"); createCipheriv("aes-256-gcm", k, i);');
    assert.equal(p.run(["--check", "--forbid-quantum-vulnerable", "src"]).code, 0);
  });

  it("ORs with --forbid-rsa and --forbid", () => {
    const f = scanCrypto(SAMPLE, "a.ts").findings;
    const v = findViolations(f, { forbid: ["sha1"], forbidQuantumVulnerable: true });
    assert.deepEqual(v.map((x) => x.algorithm).sort(), ["ecdsa-with-sha256", "rsa", "sha1"]);
  });

  it("reads forbidQuantumVulnerable from the config file", () => {
    p.write("cupel.config.json", '{"forbidQuantumVulnerable": true}');
    assert.equal(p.run(["--check", "src"]).code, 1);
  });
});
