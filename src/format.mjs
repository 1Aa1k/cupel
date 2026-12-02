import { QUANTUM_STATUSES } from "./quantum.mjs";
import { IGNORE_MARKER, FAMILIES, summarise } from "./scan.mjs";

function pad(rows) {
  const widths = rows[0].map((_, c) => Math.max(...rows.map((r) => String(r[c]).length)));
  return rows.map((r) => r.map((cell, c) => String(cell).padEnd(widths[c])).join("  ").trimEnd());
}

function countLines(title, counts) {
  const entries = Object.entries(counts);
  if (entries.length === 0) return [`${title}: none`];
  return [`${title}:`, ...entries.map(([k, n]) => `  ${k}: ${n}`)];
}

export function formatText(report) {
  const out = [];
  if (report.findings.length > 0) {
    const rows = [["FILE", "LINE", "PRIMITIVE", "ALGORITHM"]];
    for (const f of report.findings) rows.push([f.file, f.line, f.primitive, f.algorithm]);
    out.push(...pad(rows), "");
  }
  const s = summarise(report);
  out.push(`Files scanned: ${s.filesScanned}`, `Call sites: ${s.total}`, `Ignored (${IGNORE_MARKER}): ${s.ignored}`);
  out.push(...countLines("By algorithm", s.byAlgorithm), ...countLines("By primitive", s.byPrimitive));
  out.push(`Skipped: ${s.skipped}`);
  for (const k of report.skipped) out.push(`  skipped ${k.file}: ${k.reason}`);
  for (const e of report.errors) out.push(`ERROR ${e.file}: ${e.message}`);
  return out.join("\n");
}

/** Counts in QUANTUM_STATUSES order (worst first) instead of alphabetical. */
function orderedQuantum(counts) {
  return Object.fromEntries(QUANTUM_STATUSES.filter((q) => counts[q]).map((q) => [q, counts[q]]));
}

const FAMILY_ORDER = [...FAMILIES, "unknown"];

function where(f) {
  const hint = f.hint ? `  (file names ${f.hint})` : "";
  return `${f.file}:${f.line}  ${f.primitive}  ${f.algorithm}  [${f.category}]${hint}  quantum:${f.quantum}`;
}

/** Human summary for --report: counts per risk family, then every call site by family, then bare mentions. */
export function formatReport(report) {
  const s = summarise(report);
  const out = [`Crypto call sites: ${s.total} in ${s.filesScanned} files (bare mentions: ${s.mentions}, ignored: ${s.ignored})`, "", "By risk family:"];
  for (const fam of FAMILY_ORDER) if (s.byFamily[fam]) out.push(`  ${fam}: ${s.byFamily[fam]}`);
  if (s.total === 0) out.push("  none");
  out.push("", ...countLines("By quantum status", orderedQuantum(s.byQuantum)));
  for (const fam of FAMILY_ORDER) {
    const rows = report.findings.filter((f) => f.family === fam);
    if (rows.length === 0) continue;
    out.push("", `${fam} (${rows.length}):`, ...rows.map((f) => `  ${where(f)}`));
  }
  if ((report.mentions ?? []).length > 0) {
    out.push("", "Mentions (algorithm named, no call on that line; not counted above):");
    for (const m of report.mentions) out.push(`  ${m.file}:${m.line}  ${m.algorithm}  [${m.family}]  quantum:${m.quantum}`);
  }
  for (const k of report.skipped) out.push(`skipped ${k.file}: ${k.reason}`);
  for (const e of report.errors) out.push(`ERROR ${e.file}: ${e.message}`);
  return out.join("\n");
}

export function formatJson(report) {
  return JSON.stringify({ ...report, summary: summarise(report) }, null, 2);
}
