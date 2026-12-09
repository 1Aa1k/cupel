import { VERSION } from "./version.mjs";
import { fingerprintAll } from "./baseline.mjs";

export const SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
const INFO_URI = "https://github.com/1Aa1k/cupel";

const STATUS_TEXT = {
  vulnerable: "quantum-vulnerable (broken by a large quantum computer; NIST IR 8547 deprecates after 2030, disallows after 2035)",
  weak: "classically weak",
  weakened: "weakened under a quantum computer (reduced security margin)",
  safe: "quantum-safe by algorithm name",
  unknown: "algorithm not resolved (dynamic or not in the table)",
};

/** warning for quantum-vulnerable or classically weak, note for everything else. */
export const levelOf = (f) => (f.quantum === "vulnerable" || f.quantum === "weak" ? "warning" : "note");

const ruleId = (f) => `cupel.${f.family}.${f.quantum}`;

function ruleFor(f) {
  const text = `${f.family} crypto call, ${STATUS_TEXT[f.quantum] ?? f.quantum}`;
  return {
    id: ruleId(f),
    name: `${f.family}-${f.quantum}`,
    shortDescription: { text },
    fullDescription: { text: `${text}. Reported by cupel from the algorithm name at the call site.` },
    helpUri: `${INFO_URI}#sarif`,
    defaultConfiguration: { level: levelOf(f) },
    properties: { tags: ["cryptography", `family:${f.family}`, `quantum:${f.quantum}`] },
  };
}

const toUri = (file) => file.split("/").map(encodeURIComponent).join("/");

function resultFor(f, ruleIndex, print) {
  const result = {
    ruleId: ruleId(f),
    ruleIndex,
    level: levelOf(f),
    message: { text: `${f.primitive}(${f.algorithm}) [${f.category}], quantum status: ${f.quantum}` },
    locations: [{ physicalLocation: { artifactLocation: { uri: toUri(f.file), uriBaseId: "%SRCROOT%" }, region: { startLine: f.line } } }],
  };
  if (print) result.partialFingerprints = { "cupelFingerprint/v1": print };
  return result;
}

/** SARIF 2.1.0 log for the given findings (already filtered by the caller). Reads sources for stable fingerprints when `cwd` is set. */
export function toSarif(findings, { cwd = null } = {}) {
  const rules = [];
  const index = new Map();
  for (const f of findings) {
    if (!index.has(ruleId(f))) {
      index.set(ruleId(f), rules.length);
      rules.push(ruleFor(f));
    }
  }
  const prints = cwd ? fingerprintAll(findings, cwd) : [];
  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "cupel", version: VERSION, informationUri: INFO_URI, rules } },
        originalUriBaseIds: { "%SRCROOT%": { description: { text: "Directory cupel was run from" } } },
        results: findings.map((f, i) => resultFor(f, index.get(ruleId(f)), prints[i])),
      },
    ],
  };
}
