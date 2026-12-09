/** Language dispatch: extension -> scanner. Each scanner returns { findings, mentions, ignored }. */
import path from "node:path";
import { JS_EXTENSIONS, scanJs } from "./js.mjs";
import { PYTHON_EXTENSIONS, scanPython } from "./python.mjs";
import { GO_EXTENSIONS, scanGo } from "./go.mjs";
import { JAVA_EXTENSIONS, scanJava } from "./java.mjs";

const scanners = new Map();
for (const ext of JS_EXTENSIONS) scanners.set(ext, (src, file, o) => scanJs(src, file, o.crypto, o.mentions));
for (const ext of PYTHON_EXTENSIONS) scanners.set(ext, scanPython);
for (const ext of GO_EXTENSIONS) scanners.set(ext, scanGo);
for (const ext of JAVA_EXTENSIONS) scanners.set(ext, scanJava);

export const EXTENSIONS = new Set(scanners.keys());

/** Scan `source` with the module for `file`'s extension (JS when unknown, for virtual names like "<input>"). */
export function scanByExtension(source, file, { crypto = false, mentions = true } = {}) {
  const scan = scanners.get(path.extname(file).toLowerCase()) ?? scanners.get(".js");
  return scan(source, file, { crypto, mentions });
}
