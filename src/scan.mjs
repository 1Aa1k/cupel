/**
 * Cupel scanner core. Line-based pattern matching, NOT a parser: see README "Limits".
 * Per-language rules live in ./lang (js, python, go, java), chosen by file extension; this file
 * holds the pure entry points and the directory walker.
 *
 * Blind spots, summarised:
 *   - A match inside a comment or string literal counts as a finding.
 *   - The algorithm argument is only looked for in the few lines after the opening paren.
 *   - Algorithms built from strings or variables read `dynamic`, never resolved.
 *   - Aliased imports (other than JS node:crypto named imports) and wrapper functions are not seen.
 *   - Files with a NUL byte, or a line over MAX_LINE_CHARS (minified bundle), are skipped.
 *   - A line containing `cupel: ignore` (or directly below one) is skipped and counted.
 * Treat a pass as "no known pattern found", not as proof.
 */
import { readdirSync, readFileSync, statSync, lstatSync } from "node:fs";
import path from "node:path";
import { EXTENSIONS, scanByExtension } from "./lang/index.mjs";
import { LOOKAHEAD_LINES, MAX_LINE_CHARS, IGNORE_MARKER } from "./lang/common.mjs";
import { ALGORITHM_TABLE, FAMILIES, MENTION_TERMS, classifyAlgorithm, normaliseAlgorithm } from "./table.mjs";

export { EXTENSIONS, LOOKAHEAD_LINES, IGNORE_MARKER, ALGORITHM_TABLE, FAMILIES, MENTION_TERMS, classifyAlgorithm, normaliseAlgorithm };
export const SKIP_DIRS = new Set(["node_modules", ".next", "dist", "build", "coverage", ".git", "venv", ".venv", "__pycache__", "vendor", "target"]);
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_FILES = 20000;

/** Pure: hash/KDF-scope scan. `file`'s extension picks the language (JS for virtual names). */
export function scanSourceDetailed(source, file = "<input>") {
  const { findings, ignored } = scanByExtension(source, file, { crypto: false, mentions: false });
  return { findings, ignored };
}

/** Pure: like scanSourceDetailed but returns only the findings. */
export function scanSource(source, file = "<input>") {
  return scanSourceDetailed(source, file).findings;
}

/**
 * Pure: the whole crypto scope (hashes, signatures, encryption, key exchange, KDFs).
 * Returns call-site `findings`, bare-name `mentions`, and the ignored count.
 */
export function scanCrypto(source, file = "<input>", { mentions = true } = {}) {
  return scanByExtension(source, file, { crypto: true, mentions });
}

export function toPosix(p) {
  return p.split(path.sep).join("/");
}

function* walk(dir, report) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch (err) {
    report.errors.push({ file: dir, message: `cannot read directory: ${err.message}` });
    return;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      report.skipped.push({ file: full, reason: "symlink not followed" });
    } else if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(full, report);
    } else if (entry.isFile() && EXTENSIONS.has(path.extname(entry.name))) {
      yield full;
    }
  }
}

function scanOneFile(full, cwd, report, opts) {
  const rel = toPosix(path.relative(cwd, full));
  try {
    const size = statSync(full).size;
    if (size > MAX_FILE_BYTES) {
      report.skipped.push({ file: rel, reason: `over ${MAX_FILE_BYTES} bytes (${size})` });
      return;
    }
    const source = readFileSync(full, "utf8");
    if (opts.crypto) {
      // Extra guards for the wider scope only, so hash-only runs behave exactly as before.
      const reason = unscannableReason(source);
      if (reason) {
        report.skipped.push({ file: rel, reason });
        return;
      }
    }
    report.filesScanned += 1;
    const result = opts.crypto ? scanCrypto(source, rel, { mentions: opts.mentions }) : scanSourceDetailed(source, rel);
    report.findings.push(...result.findings);
    report.mentions.push(...(result.mentions ?? []));
    report.ignored += result.ignored;
  } catch (err) {
    report.errors.push({ file: rel, message: err.message });
  }
}

/** Binary (NUL byte) or minified/bundled (one enormous line) input is not worth line-scanning. */
function unscannableReason(source) {
  if (source.includes("\0")) return "binary (NUL byte)";
  let longest = 0;
  let start = 0;
  for (let i = source.indexOf("\n"); ; i = source.indexOf("\n", start)) {
    const end = i === -1 ? source.length : i;
    longest = Math.max(longest, end - start);
    if (i === -1) break;
    start = i + 1;
  }
  return longest > MAX_LINE_CHARS ? `minified or bundled (line of ${longest} chars)` : null;
}

/**
 * Walk roots (relative to cwd) and scan every eligible file. Throws past MAX_FILES.
 * `crypto: true` widens the scan from hash primitives to every family in the table.
 */
export function scanRoots(roots, { cwd = process.cwd(), crypto = false, mentions = true } = {}) {
  const report = { findings: [], mentions: [], filesScanned: 0, ignored: 0, skipped: [], errors: [] };
  let seen = 0;
  for (const root of roots) {
    const abs = path.resolve(cwd, root);
    let stat;
    try {
      stat = lstatSync(abs);
    } catch (err) {
      report.errors.push({ file: toPosix(root), message: `cannot read root: ${err.message}` });
      continue;
    }
    const files = stat.isDirectory() ? walk(abs, report) : [abs];
    for (const full of files) {
      seen += 1;
      if (seen > MAX_FILES) throw new Error(`more than ${MAX_FILES} files under the given roots; narrow the roots`);
      scanOneFile(full, cwd, report, { crypto, mentions });
    }
  }
  return report;
}

function countBy(findings, key) {
  const counts = {};
  for (const f of findings) counts[f[key]] = (counts[f[key]] ?? 0) + 1;
  return Object.fromEntries(Object.entries(counts).sort(([a], [b]) => a.localeCompare(b)));
}

export function summarise(report) {
  return {
    filesScanned: report.filesScanned,
    total: report.findings.length,
    ignored: report.ignored,
    byAlgorithm: countBy(report.findings, "algorithm"),
    byPrimitive: countBy(report.findings, "primitive"),
    byFamily: countBy(report.findings, "family"),
    byCategory: countBy(report.findings, "category"),
    byQuantum: countBy(report.findings, "quantum"),
    mentions: (report.mentions ?? []).length,
    skipped: report.skipped.length,
    errors: report.errors.length,
  };
}
