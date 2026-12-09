import { readFileSync } from "node:fs";
import { scanCrypto, scanSource } from "../src/scan.mjs";

const FIXTURES = new URL("./langfixtures/", import.meta.url);
const fixture = (name) => readFileSync(new URL(name, FIXTURES), "utf8");

/** Findings from a fixture file; `crypto` false = the default hash-only scope. */
export function scanFixture(name, { crypto = true } = {}) {
  const source = fixture(name);
  return crypto ? scanCrypto(source, name) : { findings: scanSource(source, name), mentions: [], ignored: 0 };
}

/** `algorithm@line` pairs for compact assertions. */
export const at = (findings) => findings.map((f) => `${f.algorithm}@${f.line}`);
export const find = (findings, line, primitive) => findings.filter((f) => f.line === line && (!primitive || f.primitive === primitive));
export { scanCrypto, scanSource };
