import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scanRoots } from "../src/scan.mjs";
import { toCbom } from "../src/cbom.mjs";
import { VERSION } from "../src/version.mjs";
import { makeProject, SAMPLE } from "./helpers.mjs";

const schemaPath = (n) => fileURLToPath(new URL(`./schemas/${n}`, import.meta.url));
const loadSchema = (n) => JSON.parse(readFileSync(schemaPath(n), "utf8"));

let p;
beforeEach(() => {
  p = makeProject();
  p.write("src/a.ts", SAMPLE);
  p.write("src/b.ts", 'crypto.createHash("sha256");\nsign.verify(x);\njwt.sign(p, k, { algorithm: "ES256" });');
});
afterEach(() => p.cleanup());

const cbom = () => JSON.parse(p.run(["--cbom", "src"]).out);

describe("--cbom", () => {
  it("emits CycloneDX 1.6 envelope with a urn:uuid serial and cupel as the tool", () => {
    const b = cbom();
    assert.equal(b.bomFormat, "CycloneDX");
    assert.equal(b.specVersion, "1.6");
    assert.match(b.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
    assert.equal(b.metadata.tools.components[0].name, "cupel");
    assert.equal(b.metadata.tools.components[0].version, VERSION);
  });

  it("implies the wide scan and makes one component per unique algorithm", () => {
    const names = cbom().components.map((c) => c.name);
    assert.deepEqual(names, [...new Set(names)]);
    for (const n of ["SHA-256", "SHA-1", "RSA", "AES-128-GCM", "AES-256-GCM", "ES256"]) assert.ok(names.includes(n), n);
  });

  it("lists every call site of an algorithm as an occurrence with location and line", () => {
    const sha = cbom().components.find((c) => c.name === "SHA-256");
    assert.deepEqual(sha.evidence.occurrences.map((o) => [o.location, o.line]), [["src/a.ts", 3], ["src/b.ts", 1]]);
  });

  it("fills algorithmProperties where the name states them", () => {
    const by = Object.fromEntries(cbom().components.map((c) => [c.name, c.cryptoProperties.algorithmProperties]));
    assert.equal(by["AES-256-GCM"].primitive, "ae");
    assert.equal(by["AES-256-GCM"].parameterSetIdentifier, "256");
    assert.equal(by["AES-256-GCM"].nistQuantumSecurityLevel, 5);
    assert.equal(by["AES-256-GCM"].mode, "gcm");
    assert.equal(by.ES256.curve, "P-256");
    assert.equal(by.RSA.nistQuantumSecurityLevel, 0);
    assert.equal(by["SHA-256"].primitive, "hash");
  });

  it("leaves dynamic call sites out of components and counts them in metadata", () => {
    const b = cbom();
    assert.ok(!b.components.some((c) => /dynamic/i.test(c.name)));
    assert.ok(b.metadata.properties.some((x) => x.name === "cupel:unresolvedCallSites" && Number(x.value) >= 1));
  });

  it("records the quantum status on each component", () => {
    const q = Object.fromEntries(cbom().components.map((c) => [c.name, c.properties.find((x) => x.name === "cupel:quantum").value]));
    assert.equal(q.RSA, "vulnerable");
    assert.equal(q["SHA-1"], "weak");
  });

  it("is rejected together with --json", () => {
    assert.equal(p.run(["--cbom", "--json"]).code, 2);
  });

  it("validates against the official CycloneDX 1.6 JSON schema", async (t) => {
    let Ajv, addFormats;
    try {
      Ajv = (await import("ajv")).default;
      addFormats = (await import("ajv-formats")).default;
    } catch {
      return t.skip("ajv not installed (npm i)");
    }
    const ajv = new Ajv({ strict: false, allErrors: true, logger: false });
    addFormats(ajv);
    ajv.addSchema(loadSchema("spdx.schema.json"));
    ajv.addSchema(loadSchema("jsf-0.82.schema.json"));
    const validate = ajv.compile(loadSchema("bom-1.6.schema.json"));
    const bom = toCbom(scanRoots(["src"], { cwd: p.dir, crypto: true }));
    assert.ok(validate(bom), JSON.stringify(validate.errors?.slice(0, 5), null, 1));
  });
});
