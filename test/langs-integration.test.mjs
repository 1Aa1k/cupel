import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { makeProject } from "./helpers.mjs";

const fx = (n) => readFileSync(new URL(`./langfixtures/${n}`, import.meta.url), "utf8");

function mixedProject() {
  const p = makeProject();
  p.write("svc/app.py", fx("crypto_demo.py"));
  p.write("srv/main.go", fx("crypto_demo.go"));
  p.write("src/CryptoDemo.java", fx("CryptoDemo.java"));
  p.write("venv/lib/skip.py", 'hashlib.md5(b"")\n');
  p.write("vendor/x/skip.go", "_ = md5.Sum(b)\n");
  p.write("target/skip.java", 'MessageDigest.getInstance("MD5");\n');
  p.write("__pycache__/skip.py", 'hashlib.md5(b"")\n');
  return p;
}

test("langs: a mixed project scans all three languages and skips venv, vendor, target, __pycache__", () => {
  const p = mixedProject();
  try {
    const { code, out } = p.run(["--crypto", "--json", "."]);
    assert.ok([0, 1].includes(code));
    const files = new Set(JSON.parse(out).findings.map((f) => f.file));
    assert.deepEqual([...files].sort(), ["src/CryptoDemo.java", "srv/main.go", "svc/app.py"]);
  } finally {
    p.cleanup();
  }
});

test("langs: --forbid-rsa fails on python, go and java call sites", () => {
  const p = mixedProject();
  try {
    const r = p.run(["--check", "--forbid-rsa", "."]);
    assert.equal(r.code, 1);
    for (const f of ["svc/app.py", "srv/main.go", "src/CryptoDemo.java"]) assert.match(r.out + r.err, new RegExp(f.replace(".", "\\.")));
  } finally {
    p.cleanup();
  }
});

test("langs: --forbid-quantum-vulnerable fails and CBOM lists components from every language", () => {
  const p = mixedProject();
  try {
    assert.equal(p.run(["--check", "--forbid-quantum-vulnerable", "."]).code, 1);
    const cbom = JSON.parse(p.run(["--cbom", "."]).out);
    const names = cbom.components.map((c) => c.name);
    assert.ok(names.includes("RSA") && names.includes("ML-KEM-768") && names.includes("RS256"));
    const sarif = JSON.parse(p.run(["--sarif", "."]).out);
    const uris = sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
    assert.ok(uris.some((u) => u.endsWith(".py")) && uris.some((u) => u.endsWith(".go")) && uris.some((u) => u.endsWith(".java")));
  } finally {
    p.cleanup();
  }
});

test("langs: a baseline written from a mixed project passes, then fails on a new python finding", () => {
  const p = mixedProject();
  try {
    assert.equal(p.run(["--write-baseline", ".cupel-baseline.json", "."]).code, 0);
    assert.equal(p.run(["--check", "--forbid-quantum-vulnerable", "--baseline", ".cupel-baseline.json", "."]).code, 0);
    p.write("svc/new.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=4096)\n");
    assert.equal(p.run(["--check", "--forbid-quantum-vulnerable", "--baseline", ".cupel-baseline.json", "."]).code, 1);
  } finally {
    p.cleanup();
  }
});
