import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { FAMILIES, classifyAlgorithm, normaliseAlgorithm, scanRoots, toPosix } from "./scan.mjs";
import { formatJson, formatReport, formatText } from "./format.mjs";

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
  --config <file>     config file (default: ./${CONFIG_FILE} if present)
  --help              show this text

Config (${CONFIG_FILE}): { "allowDirs": [], "allowFiles": [], "forbid": [], "forbidFamilies": [], "forbidRsa": false, "paths": [] }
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
export function findViolations(findings, { forbid = [], forbidFamilies = [], forbidRsa = false, allowDirs = [], allowFiles = [] }) {
  const algs = new Set(forbid.map(normaliseAlgorithm));
  const dirs = allowDirs.map(normDir);
  const files = allowFiles.map(parseAllowFile);
  const narrowed = algs.size > 0 || forbidFamilies.length > 0 || forbidRsa;
  return findings.filter((f) => {
    if (isAllowed(f, dirs, files)) return false;
    return !narrowed || algs.has(f.algorithm) || forbidFamilies.includes(f.family) || (forbidRsa && isRsa(f.algorithm));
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
  return cfg;
}

/** Run the CLI. Returns the exit code; writes through `out`/`err`. */
export function main(argv, { cwd = process.cwd(), out = console.log, err = console.error } = {}) {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (e) {
    err(`${e.message}\n\n${USAGE}`);
    return 2;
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
    err(`cupel: ${e.message}`);
    return 2;
  }
  const rules = {
    allowDirs: values.allow ?? cfg.allowDirs ?? [],
    allowFiles: values["allow-file"] ?? cfg.allowFiles ?? [],
    forbid: values.forbid ?? cfg.forbid ?? [],
    forbidFamilies: values["forbid-family"] ?? cfg.forbidFamilies ?? [],
    forbidRsa: values["forbid-rsa"] ?? cfg.forbidRsa ?? false,
  };
  const badFamily = rules.forbidFamilies.find((f) => !FAMILIES.includes(f));
  if (badFamily) {
    err(`unknown family "${badFamily}" (expected ${FAMILIES.join(", ")})\n\n${USAGE}`);
    return 2;
  }
  const roots = positionals.length > 0 ? positionals : cfg.paths?.length ? cfg.paths : ["."];
  const crypto = Boolean(values.crypto || values.report || values.check);
  let report;
  try {
    report = scanRoots(roots, { cwd, crypto, mentions: !values["no-mentions"] });
  } catch (e) {
    err(`cupel: ${e.message}`);
    return 2;
  }
  if (!values.check) {
    if (values.json) out(formatJson(report));
    else out(values.report || values.crypto ? formatReport(report) : formatText(report));
    return 0;
  }
  return runCheck(report, rules, { out, err });
}

function runCheck(report, rules, { out, err }) {
  const violations = findViolations(report.findings, rules);
  for (const k of report.skipped) err(`cupel: skipped ${k.file}: ${k.reason}`);
  for (const e of report.errors) err(`cupel: ERROR ${e.file}: ${e.message}`);
  for (const v of violations) out(`${v.file}:${v.line}  ${v.primitive}  ${v.algorithm}  [${v.family}]`);
  if (violations.length > 0 || report.errors.length > 0) return 1;
  out(`cupel: pass (${report.filesScanned} files, ${report.findings.length} call sites, none outside allowances)`);
  return 0;
}
