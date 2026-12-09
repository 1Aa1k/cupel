import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { main } from "../src/cli.mjs";

/** A throwaway project directory with write() and run() helpers. */
export function makeProject() {
  const dir = mkdtempSync(path.join(tmpdir(), "cupel-"));
  return {
    dir,
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
    write(rel, body) {
      const full = path.join(dir, rel);
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, body);
    },
    run(args) {
      const out = [];
      const err = [];
      const code = main(args, { cwd: dir, out: (s) => out.push(s), err: (s) => err.push(s) });
      return { code, out: out.join("\n"), err: err.join("\n") };
    },
  };
}

export const SAMPLE = `import crypto from "node:crypto";
export const a = crypto.createHash("sha1").update(x).digest("hex");
export const b = crypto.createHash("sha256");
export const c = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
export const d = crypto.createCipheriv("aes-128-gcm", k, iv);
export const e = crypto.createCipheriv("aes-256-gcm", k, iv);
export const f = crypto.createSign("ecdsa-with-SHA256");
export const g = crypto.createHash(name);
`;
