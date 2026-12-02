/** Pieces every language module shares: findings, argument windows, mentions, ignore markers. */
import { quantumOf } from "../quantum.mjs";
import { classifyAlgorithm, canonicalLiteral, HASH_NAME, MENTION_RE } from "../table.mjs";

export const LOOKAHEAD_LINES = 4;
export const MAX_ARGS_CHARS = 2000;
export const MAX_LINE_CHARS = 20000;
export const LITERAL_HASH_RE = new RegExp(String.raw`(["'\`])(${HASH_NAME})\1`, "i");
export const ANCHORED_LITERAL_RE = /^\s*(?:\{\s*name\s*:\s*)?(["'`])([^"'`$\n]+)\1/;
export const LITERAL_RE = /(["'`])([^"'`$\n]{1,64})\1/g;
/** Opt-out marker: on the call line or the line directly above it. */
export const IGNORE_MARKER = "cupel: ignore";

export function isIgnored(lines, index) {
  return lines[index].includes(IGNORE_MARKER) || (index > 0 && lines[index - 1].includes(IGNORE_MARKER));
}

/** `over` lets a resolver override the rule's family / category for one result (Java SecretKeyFactory). */
export function makeFinding(file, line, prim, algorithm, row, over = {}) {
  const hit = row === undefined ? classifyAlgorithm(algorithm === "n/a" ? prim.name : algorithm) : row;
  return {
    file,
    line,
    primitive: over.primitive ?? prim.name,
    algorithm,
    family: over.family ?? prim.family ?? hit?.family ?? "unknown",
    category: over.category ?? prim.category ?? hit?.category ?? prim.fallbackCategory ?? "unknown",
    quantum: quantumOf(hit, algorithm === "n/a" ? prim.name : algorithm),
  };
}

/** Text of a call's argument list, from just after `(` to its matching `)` (bounded). */
export function callArgs(lines, index, from) {
  let depth = 0;
  let out = "";
  const last = Math.min(lines.length, index + 1 + LOOKAHEAD_LINES);
  for (let j = index; j < last; j += 1) {
    const text = j === index ? lines[j].slice(from) : lines[j];
    for (const ch of text) {
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        if (depth === 0) return out;
        depth -= 1;
      }
      out += ch;
      if (out.length > MAX_ARGS_CHARS) return out;
    }
    out += "\n";
  }
  return out;
}

/** First algorithm-table literal in `args`; a bare hash literal only wins when nothing else does. */
export function resolveArgsLiteral(args) {
  let hash = null;
  for (const m of args.matchAll(LITERAL_RE)) {
    const row = classifyAlgorithm(m[2]);
    if (!row) continue;
    if (row.id === "hash") {
      hash ??= { raw: m[2], row };
      continue;
    }
    if (row.preferHash && hash) return { algorithm: canonicalLiteral(hash.raw), row };
    return { algorithm: canonicalLiteral(m[2]), row };
  }
  return hash ? { algorithm: canonicalLiteral(hash.raw), row: hash.row } : { algorithm: "dynamic", row: null };
}

/** Bare algorithm names (comment, header, constant) on lines that have no call finding. */
export function findMentions(lines, file, findings) {
  const callLines = new Set(findings.map((f) => f.line));
  const mentions = [];
  lines.forEach((line, index) => {
    if (callLines.has(index + 1) || line.length > MAX_LINE_CHARS || isIgnored(lines, index)) return;
    const seen = new Set();
    for (const m of line.matchAll(MENTION_RE)) {
      const algorithm = m[0].toLowerCase();
      if (seen.has(algorithm)) continue;
      seen.add(algorithm);
      const row = classifyAlgorithm(algorithm);
      mentions.push({ file, line: index + 1, algorithm, family: row?.family ?? "unknown", quantum: quantumOf(row, algorithm) });
    }
  });
  return mentions;
}

/** A public-key call whose algorithm is hidden in a key object gets a `hint` when the file names exactly one. */
export function annotateDynamic(findings, mentions) {
  const named = new Set([...mentions, ...findings.filter((f) => f.algorithm !== "dynamic")].filter((x) => x.family === "public-key").map((x) => x.algorithm));
  if (named.size !== 1) return;
  const [only] = named;
  for (const f of findings) if (f.algorithm === "dynamic" && f.family === "public-key") f.hint = only;
}
