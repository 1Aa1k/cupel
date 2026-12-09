import { createHash } from "node:crypto";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

export const BASELINE_VERSION = 1;
const MAX_BASELINE_BYTES = 20 * 1024 * 1024;
const MAX_BASELINE_ENTRIES = 200000;
const FINGERPRINT_RE = /^[0-9a-f]{32}$/;

/** Line text with whitespace collapsed, so re-indenting or reformatting spaces keeps a match. */
export const normaliseLine = (text) => text.replace(/\s+/g, " ").trim();

/** file + primitive + algorithm + normalised line text. The line NUMBER is deliberately left out. */
export function fingerprint(finding, lineText) {
  const key = [finding.file, finding.primitive, finding.algorithm, normaliseLine(lineText)].join("\0");
  return createHash("sha256").update(key).digest("hex").slice(0, 32);
}

/** Fingerprints for findings, reading each source file once. A file that cannot be read throws. */
export function fingerprintAll(findings, cwd) {
  const cache = new Map();
  const linesOf = (file) => {
    if (!cache.has(file)) cache.set(file, readFileSync(path.resolve(cwd, file), "utf8").split(/\r?\n/));
    return cache.get(file);
  };
  return findings.map((f) => fingerprint(f, linesOf(f.file)[f.line - 1] ?? ""));
}

export function writeBaseline(file, findings, cwd) {
  const prints = fingerprintAll(findings, cwd);
  const entries = findings.map((f, i) => ({ fingerprint: prints[i], file: f.file, primitive: f.primitive, algorithm: f.algorithm }));
  writeFileSync(path.resolve(cwd, file), `${JSON.stringify({ version: BASELINE_VERSION, findings: entries }, null, 2)}\n`);
  return entries.length;
}

/** Read and validate a baseline file. Returns a Map fingerprint -> count. Throws a clear Error on any problem. */
export function loadBaseline(file, cwd) {
  const full = path.resolve(cwd, file);
  const label = `baseline ${file}`;
  let raw;
  try {
    if (statSync(full).size > MAX_BASELINE_BYTES) throw new Error(`larger than ${MAX_BASELINE_BYTES} bytes`);
    raw = readFileSync(full, "utf8");
  } catch (e) {
    throw new Error(`cannot read ${label}: ${e.message}`);
  }
  let data;
  try {
    data = JSON.parse(raw);
  } catch (e) {
    throw new Error(`${label} is not valid JSON: ${e.message}`);
  }
  return countFingerprints(data, label);
}

function countFingerprints(data, label) {
  if (data === null || typeof data !== "object" || Array.isArray(data) || data.version !== BASELINE_VERSION || !Array.isArray(data.findings)) {
    throw new Error(`${label} has the wrong shape (expected {"version": ${BASELINE_VERSION}, "findings": [...]}); regenerate it with --write-baseline`);
  }
  if (data.findings.length > MAX_BASELINE_ENTRIES) throw new Error(`${label} has more than ${MAX_BASELINE_ENTRIES} entries`);
  const counts = new Map();
  data.findings.forEach((entry, i) => {
    const fp = entry?.fingerprint;
    if (typeof fp !== "string" || !FINGERPRINT_RE.test(fp)) throw new Error(`${label}: findings[${i}].fingerprint must be 32 hex characters`);
    counts.set(fp, (counts.get(fp) ?? 0) + 1);
  });
  return counts;
}

/** Findings not covered by the baseline. Duplicates match one-for-one, so a copy-pasted call counts as new. */
export function newFindings(findings, baseline, cwd) {
  const prints = fingerprintAll(findings, cwd);
  const left = new Map(baseline);
  return findings.filter((_, i) => {
    const n = left.get(prints[i]) ?? 0;
    if (n === 0) return true;
    left.set(prints[i], n - 1);
    return false;
  });
}
