import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { makeProject, SAMPLE } from "./helpers.mjs";

let p;
beforeEach(() => {
  p = makeProject();
  p.write("src/a.ts", SAMPLE);
});
afterEach(() => p.cleanup());

const BASE = ["--check", "--forbid-quantum-vulnerable", "--baseline", "base.json", "src"];
const bless = () => p.run(["--write-baseline", "base.json", "src"]);

describe("baseline gate", () => {
  it("writes every current finding with a fingerprint and no line numbers", () => {
    const r = bless();
    assert.equal(r.code, 0);
    const file = JSON.parse(readFileSync(path.join(p.dir, "base.json"), "utf8"));
    assert.equal(file.version, 1);
    assert.equal(file.findings.length, 7);
    assert.ok(file.findings.every((f) => /^[0-9a-f]{32}$/.test(f.fingerprint) && !("line" in f)));
  });

  it("passes --check when every finding is already in the baseline", () => {
    bless();
    const r = p.run(BASE);
    assert.equal(r.code, 0);
    assert.match(r.out, /none new beyond the baseline/);
  });

  it("still matches after the code moves to other lines or is re-indented", () => {
    bless();
    p.write("src/a.ts", `// header\n\n\n${SAMPLE.replace("export const c =", "export const c =   ")}`);
    assert.equal(p.run(BASE).code, 0);
  });

  it("fails on a new finding and lists only that one", () => {
    bless();
    p.write("src/a.ts", `${SAMPLE}export const h = crypto.generateKeyPairSync("ed25519");\n`);
    const r = p.run(BASE);
    assert.equal(r.code, 1);
    assert.deepEqual(r.out.split("\n").map((l) => l.split(/\s+/)[2]), ["ed25519"]);
  });

  it("treats a copy-pasted duplicate of a baselined call as new", () => {
    bless();
    p.write("src/a.ts", `${SAMPLE}${SAMPLE.split("\n")[3]}\n`);
    assert.equal(p.run(BASE).code, 1);
  });

  it("treats the same call moved to another file as new, because the file is part of the fingerprint", () => {
    bless();
    p.write("src/b.ts", 'crypto.generateKeyPairSync("rsa");');
    assert.equal(p.run(BASE).code, 1);
  });

  it("takes the baseline path from the config file", () => {
    bless();
    p.write("cupel.config.json", '{"baseline": "base.json", "forbidQuantumVulnerable": true}');
    assert.equal(p.run(["--check", "src"]).code, 0);
    p.write("src/b.ts", 'crypto.generateKeyPairSync("rsa");');
    assert.equal(p.run(["--check", "src"]).code, 1);
  });

  it("rejects --baseline without --check", () => {
    bless();
    assert.equal(p.run(["--baseline", "base.json", "src"]).code, 2);
  });
});

describe("baseline file validation", () => {
  const bad = {
    "not json": "{nope",
    "a json array": "[]",
    "a wrong version": '{"version": 2, "findings": []}',
    "findings not an array": '{"version": 1, "findings": {}}',
    "an entry without a fingerprint": '{"version": 1, "findings": [{"file": "x"}]}',
    "a malformed fingerprint": '{"version": 1, "findings": [{"fingerprint": "zz"}]}',
    "null": "null",
  };
  for (const [name, body] of Object.entries(bad)) {
    it(`exits 2 with a clear error for ${name}`, () => {
      p.write("base.json", body);
      const r = p.run(BASE);
      assert.equal(r.code, 2);
      assert.match(r.err, /baseline base\.json/);
      assert.equal(r.out, "");
    });
  }

  it("exits 2 when the baseline file is missing", () => {
    const r = p.run(BASE);
    assert.equal(r.code, 2);
    assert.match(r.err, /cannot read baseline/);
  });

  it("exits 2 for a bad baseline given through the config file", () => {
    p.write("base.json", "{");
    p.write("cupel.config.json", '{"baseline": "base.json"}');
    assert.equal(p.run(["--check", "src"]).code, 2);
  });
});
