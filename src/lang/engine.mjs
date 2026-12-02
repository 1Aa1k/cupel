/**
 * Generic rule scanner used by the Python, Go and Java modules (JS keeps its own, older one).
 * A rule is { name, re, family?, category?, fallbackCategory?, hashScope?, args?, pick }:
 *   re         global regex for the call; it ends at the opening paren when `args` is true
 *   args       read the balanced argument list after the match and hand it to `pick`
 *   hashScope  also found by a plain (no --crypto) run, like the JS hash primitives
 *   pick       (match, args) => false (not a finding) | null (dynamic) | "alg" | { algorithm,
 *              family?, category?, primitive? } | an array of those
 */
import { canonicalLiteral } from "../table.mjs";
import { ANCHORED_LITERAL_RE, MAX_LINE_CHARS, isIgnored, makeFinding, callArgs, findMentions, annotateDynamic } from "./common.mjs";

/** The leading string literal of an argument list, or null. */
export function firstLiteral(args) {
  return ANCHORED_LITERAL_RE.exec(args)?.[2] ?? null;
}

/** Normalise one `pick` outcome into [{ algorithm, ...overrides }]. */
function toResults(picked) {
  if (picked === false || picked === undefined) return [];
  const list = Array.isArray(picked) ? picked : [picked];
  return list.map((item) => {
    const r = typeof item === "string" || item === null ? { algorithm: item } : item;
    return { ...r, algorithm: r.algorithm ? canonicalLiteral(r.algorithm) : "dynamic" };
  });
}

function scanRule(rule, lines, index, file, out) {
  const line = lines[index];
  for (const match of line.matchAll(rule.re)) {
    const args = rule.args ? callArgs(lines, index, match.index + match[0].length) : "";
    const results = toResults(rule.pick(match, args));
    if (results.length > 0 && isIgnored(lines, index)) {
      out.ignored += 1;
      continue;
    }
    for (const r of results) out.findings.push(makeFinding(file, index + 1, rule, r.algorithm, undefined, r));
  }
}

export function scanRules(source, file, rules, { crypto = false, mentions = true } = {}) {
  const lines = source.split(/\r?\n/);
  const active = crypto ? rules : rules.filter((r) => r.hashScope);
  const out = { findings: [], mentions: [], ignored: 0 };
  lines.forEach((line, index) => {
    if (line.length > MAX_LINE_CHARS) return;
    for (const rule of active) scanRule(rule, lines, index, file, out);
  });
  if (!crypto) return out;
  out.findings.sort((a, b) => a.line - b.line);
  if (mentions) out.mentions = findMentions(lines, file, out.findings);
  annotateDynamic(out.findings, out.mentions);
  return out;
}
