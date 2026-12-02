import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { FAMILIES, classifyAlgorithm, normaliseAlgorithm, scanRoots, toPosix } from "./scan.mjs";
import { formatJson, formatReport, formatText } from "./format.mjs";
import { toCbom } from "./cbom.mjs";
import { toSarif } from "./sarif.mjs";
import { loadBaseline, newFindings, writeBaseline } from "./baseline.mjs";

export const CONFIG_FILE = "cupel.config.json";

export const USAGE = `Usage: cupel [options] [path ...]

  Paths default to the current directory.

  (default)           inventory of hash call sites (createHash, createHmac, subtle.digest, pbkdf2 ...)
  --crypto            widen the scan to signatures, encryption, key exchange and key derivation
  --report            human summary of the wide scan: counts per family, then file:line per
                      call site, then bare mentions of an algorithm name (implies --crypto)
  --json              print the result as JSON
  --no-mentions       leave bare mentions out of the wide scan
  --check             exit 1 if any call site sits outside the allowed dirs/files (implies --crypto)
  --allow <dir>       dir where crypto calls are expected (your helper module), repeatable
  --allow-file <p[:n]> file (or one line of it) where calls are allowed, repeatable
  --forbid <alg>      with --check, only fail on this algorithm (e.g. sha1), repeatable
  --forbid-family <f> with --check, only fail on this family (${FAMILIES.join(", ")}), repeatable
  --forbid-rsa        with --check, fail on any RSA form (rsa, rsa-sha256, RS256/PS256, rsa-oaep,
                      rsa-pss, sha256WithRSAEncryption, publicEncrypt/privateDecrypt ...)
                      (--forbid, --forbid-family and --forbid-rsa together: fail on any)
  --forbid-quantum-vulnerable
                      with --check, fail on any quantum-vulnerable algorithm (RSA, ECDSA, EdDSA,
                      DH, ECDH, X25519 ...); ORs with the other --forbid flags
  --cbom              print a CycloneDX 1.6 CBOM (JSON) of the algorithms found (implies --crypto)
  --sarif             print SARIF 2.1.0 for GitHub code scanning (implies --crypto); with --check,
                      only the findings --check would fail
  --write-baseline <file>
                      write the current findings to <file> as the accepted baseline (implies --crypto)
  --baseline <file>   with --check, fail only on findings not in the baseline file
  --config <file>     config file (default: ./${CONFIG_FILE} if present)
  --help              show this text

Config (${CONFIG_FILE}): { "allowDirs": [], "allowFiles": [], "forbid": [], "forbidFamilies": [], "forbidRsa": false, "forbidQuantumVulnerable": false, "baseline": "", "paths": [] }
Flags given on the command line replace the same key from the config file.
Suppress one site with a comment containing "cupel: ignore" on or directly above the line.

Exit codes: 0 ok, 1 violations or scan errors in --check mode, 2 bad usage.`;

const OPTIONS = {
  json: { type: "boolean" },
  crypto: { type: "boolean" },
  report: { type: "boolean" },
  "no-mentions": { type: "boolean" },
  check: { type: "boolean" },
  allow: { type: "string", multiple: true },
  "allow-file": { type: "string", multiple: true },
  forbid: { type: "string", multiple: true },
  "forbid-family": { type: "string", multiple: true },
  "forbid-rsa": { type: "boolean" },
  "forbid-quantum-vulnerable": { type: "boolean" },
  cbom: { type: "boolean" },
  sarif: { type: "boolean" },
  "write-baseline": { type: "string" },
  baseline: { type: "string" },
  config: { type: "string" },
  help: { type: "boolean" },
};

/** Parse `path` or `path:line` into a matcher entry. */
export function parseAllowFile(spec) {
  const m = /^(.*):(\d+)$/.exec(spec);
  const file = toPosix(path.normalize(m ? m[1] : spec));
  return { file, line: m ? Number(m[2]) : null };
}

const normDir = (d) => toPosix(path.normalize(d)).replace(/\/+$/, "");

function isAllowed(finding, dirs, files) {
  if (dirs.some((d) => finding.file === d || finding.file.startsWith(`${d}/`))) return true;
  return files.some((a) => a.file === finding.file && (a.line === null || a.line === finding.line));
}

const RSA_IDS = new Set(["rsa-encryption", "rsa-signature", "rsa"]);

/** True when the algorithm string classifies as any RSA form (table ids, not a separate regex). */
export const isRsa = (algorithm) => RSA_IDS.has(classifyAlgorithm(algorithm)?.id);

/**
 * Pure: findings outside the allowances. With `forbid` / `forbidFamilies` / `forbidRsa` set, only
 * findings using one of those algorithms or families count; with neither, every finding does.
 */
export function findViolations(findings, { forbid = [], forbidFamilies = [], forbidRsa = false, forbidQuantumVulnerable = false, allowDirs = [], allowFiles = [] }) {
  const algs = new Set(forbid.map(normaliseAlgorithm));
  const dirs = allowDirs.map(normDir);
  const files = allowFiles.map(parseAllowFile);
  const narrowed = algs.size > 0 || forbidFamilies.length > 0 || forbidRsa || forbidQuantumVulnerable;
  return findings.filter((f) => {
    if (isAllowed(f, dirs, files)) return false;
    return !narrowed || algs.has(f.algorithm) || forbidFamilies.includes(f.family) || (forbidRsa && isRsa(f.algorithm)) || (forbidQuantumVulnerable && f.quantum === "vulnerable");
  });
}

function loadConfig(cwd, explicit) {
  const file = path.resolve(cwd, explicit ?? CONFIG_FILE);
  if (!existsSync(file)) {
    if (explicit) throw new Error(`config file not found: ${explicit}`);
    return {};
  }
  let cfg;
  try {
    cfg = JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    throw new Error(`cannot parse ${path.basename(file)}: ${e.message}`);
  }
  for (const key of ["allowDirs", "allowFiles", "forbid", "forbidFamilies", "paths"]) {
    if (cfg[key] !== undefined && !(Array.isArray(cfg[key]) && cfg[key].every((x) => typeof x === "string"))) {
      throw new Error(`${path.basename(file)}: "${key}" must be an array of strings`);
    }
  }
  if (cfg.forbidRsa !== undefined && typeof cfg.forbidRsa !== "boolean") {
    throw new Error(`${path.basename(file)}: "forbidRsa" must be true or false`);
  }
  if (cfg.forbidQuantumVulnerable !== undefined && typeof cfg.forbidQuantumVulnerable !== "boolean") {
    throw new Error(`${path.basename(file)}: "forbidQuantumVulnerable" must be true or false`);
  }
  if (cfg.baseline !== undefined && typeof cfg.baseline !== "string") {
    throw new Error(`${path.basename(file)}: "baseline" must be a file path string`);
  }
  return cfg;
}

const fail = (err, msg) => {
  err(msg);
  return 2;
};

/** The rule set: command-line flags replace the same key from the config file. */
function buildRules(values, cfg) {
  return {
    allowDirs: values.allow ?? cfg.allowDirs ?? [],
    allowFiles: values["allow-file"] ?? cfg.allowFiles ?? [],
    forbid: values.forbid ?? cfg.forbid ?? [],
    forbidFamilies: values["forbid-family"] ?? cfg.forbidFamilies ?? [],
    forbidRsa: values["forbid-rsa"] ?? cfg.forbidRsa ?? false,
    forbidQuantumVulnerable: values["forbid-quantum-vulnerable"] ?? cfg.forbidQuantumVulnerable ?? false,
  };
}

/** Returns an error message for a bad flag combination, else null. */
function validateFlags(values, rules) {
  const badFamily = rules.forbidFamilies.find((f) => !FAMILIES.includes(f));
  if (badFamily) return `unknown family "${badFamily}" (expected ${FAMILIES.join(", ")})\n\n${USAGE}`;
  if ([values.json, values.cbom, values.sarif].filter(Boolean).length > 1) return "choose one of --json, --cbom, --sarif";
  if (values.baseline && !values.check) return "--baseline only applies together with --check";
  return null;
}

/** Violations after allowances, forbids and (when given) the baseline. */
function violationsFor(report, rules, baseline, cwd) {
  const violations = findViolations(report.findings, rules);
  return baseline ? newFindings(violations, baseline, cwd) : violations;
}

/** Run the CLI. Returns the exit code; writes through `out`/`err`. */
export function main(argv, { cwd = process.cwd(), out = console.log, err = console.error } = {}) {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (e) {
    return fail(err, `${e.message}\n\n${USAGE}`);
  }
  const { values, positionals } = parsed;
  if (values.help) {
    out(USAGE);
    return 0;
  }
  let cfg;
  try {
    cfg = loadConfig(cwd, values.config);
  } catch (e) {
    return fail(err, `cupel: ${e.message}`);
  }
  const rules = buildRules(values, cfg);
  const bad = validateFlags(values, rules);
  if (bad) return fail(err, bad);
  const roots = positionals.length > 0 ? positionals : cfg.paths?.length ? cfg.paths : ["."];
  const crypto = Boolean(values.crypto || values.report || values.check || values.cbom || values.sarif || values["write-baseline"]);
  try {
    const report = scanRoots(roots, { cwd, crypto, mentions: !values["no-mentions"] });
    const baselineFile = values.baseline ?? (values.check ? cfg.baseline : undefined);
    const baseline = baselineFile ? loadBaseline(baselineFile, cwd) : null;
    return dispatch(values, report, rules, baseline, { cwd, out, err });
  } catch (e) {
    return fail(err, `cupel: ${e.message}`);
  }
}

function dispatch(values, report, rules, baseline, { cwd, out, err }) {
  if (values["write-baseline"]) {
    const n = writeBaseline(values["write-baseline"], report.findings, cwd);
    out(`cupel: wrote baseline ${values["write-baseline"]} (${n} findings)`);
    return 0;
  }
  const violations = values.check ? violationsFor(report, rules, baseline, cwd) : null;
  if (values.cbom) out(JSON.stringify(toCbom(report), null, 2));
  else if (values.sarif) out(JSON.stringify(toSarif(violations ?? report.findings, { cwd }), null, 2));
  else if (values.json && !values.check) out(formatJson(report));
  else if (!values.check) out(values.report || values.crypto ? formatReport(report) : formatText(report));
  if (!values.check) return 0;
  // Machine-readable stdout stays clean: human lines go to stderr when JSON/SARIF/CBOM owns stdout.
  const machine = values.cbom || values.sarif;
  return runCheck(report, violations, baseline, { out: machine ? err : out, err });
}

function runCheck(report, violations, baseline, { out, err }) {
  for (const k of report.skipped) err(`cupel: skipped ${k.file}: ${k.reason}`);
  for (const e of report.errors) err(`cupel: ERROR ${e.file}: ${e.message}`);
  for (const v of violations) out(`${v.file}:${v.line}  ${v.primitive}  ${v.algorithm}  [${v.family}]`);
  if (violations.length > 0 || report.errors.length > 0) return 1;
  const note = baseline ? "none new beyond the baseline" : "none outside allowances";
  out(`cupel: pass (${report.filesScanned} files, ${report.findings.length} call sites, ${note})`);
  return 0;
}
