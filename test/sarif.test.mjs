import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { makeProject, SAMPLE } from "./helpers.mjs";
import { VERSION } from "../src/version.mjs";

let p;
beforeEach(() => {
  p = makeProject();
  p.write("src/a.ts", SAMPLE);
});
afterEach(() => p.cleanup());

const sarif = (...args) => JSON.parse(p.run(["--sarif", ...args, "src"]).out);

describe("--sarif", () => {
  it("emits a SARIF 2.1.0 log naming cupel and its version", () => {
    const log = sarif();
    assert.equal(log.version, "2.1.0");
    assert.match(log.$schema, /sarif-schema-2\.1\.0\.json$/);
    assert.deepEqual([log.runs[0].tool.driver.name, log.runs[0].tool.driver.version], ["cupel", VERSION]);
  });

  it("gives every result a relative uri and a start line", () => {
    const [r] = sarif().runs[0].results;
    const loc = r.locations[0].physicalLocation;
    assert.equal(loc.artifactLocation.uri, "src/a.ts");
    assert.ok(Number.isInteger(loc.region.startLine) && loc.region.startLine >= 1);
  });

  it("warns on quantum-vulnerable and weak sites, notes the rest", () => {
    const levels = Object.fromEntries(sarif().runs[0].results.map((r) => [r.message.text.split(" ")[0], r.level]));
    assert.equal(levels["generateKeyPair(rsa)"], "warning");
    assert.equal(levels["createHash(sha1)"], "warning");
    assert.equal(levels["createCipheriv(aes-128-gcm)"], "note");
    assert.equal(levels["createHash(sha256)"], "note");
    assert.equal(levels["createHash(dynamic)"], "note");
  });

  it("defines one rule per family and quantum status, and results point at them", () => {
    const run = sarif().runs[0];
    const ids = run.tool.driver.rules.map((r) => r.id);
    assert.deepEqual(ids, [...new Set(ids)]);
    assert.ok(ids.includes("cupel.public-key.vulnerable"));
    for (const r of run.results) assert.equal(run.tool.driver.rules[r.ruleIndex].id, r.ruleId);
  });

  it("with --check reports only what --check would fail, and exits 1", () => {
    const r = p.run(["--sarif", "--check", "--forbid-quantum-vulnerable", "src"]);
    assert.equal(r.code, 1);
    const results = JSON.parse(r.out).runs[0].results;
    assert.deepEqual(results.map((x) => x.ruleId), ["cupel.public-key.vulnerable", "cupel.public-key.vulnerable"]);
  });

  it("with --check and nothing failing emits an empty results list and exits 0", () => {
    const r = p.run(["--sarif", "--check", "--forbid", "md5", "src"]);
    assert.equal(r.code, 0);
    assert.deepEqual(JSON.parse(r.out).runs[0].results, []);
  });

  it("adds a line-number-free fingerprint so moved code keeps its alert", () => {
    const a = sarif().runs[0].results[0].partialFingerprints["cupelFingerprint/v1"];
    p.write("src/a.ts", `\n\n${SAMPLE}`);
    assert.equal(sarif().runs[0].results[0].partialFingerprints["cupelFingerprint/v1"], a);
  });
});
