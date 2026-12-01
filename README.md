# Cupel

Find every crypto call in your JS/TS codebase so you can swap any algorithm fast: hashes, signatures, encryption.

Cupel walks your source tree and lists each place that hashes, signs, verifies, encrypts, exchanges keys or derives keys. Every call site gets a file, a line, the primitive, the algorithm it names, and a family: `public-key`, `symmetric`, `hash` or `kdf`. With `--check` it fails CI when a call appears outside the directories where you expect crypto to live (your own helper module), so algorithm choices stay in one place.

Zero runtime dependencies. Node 18 or newer.

## Install

```sh
npx github:1Aa1k/cupel          # run without installing
npm i -D github:1Aa1k/cupel      # or add it to a project
```

## Usage

Run from the root of the code you want to scan, or pass paths. These examples run on this repo's `test/fixtures` directory.

Default inventory of hash call sites:

```
$ cupel
FILE                  LINE  PRIMITIVE   ALGORITHM
src/app/digest.ts     3     createHash  sha1
src/app/password.ts   3     scrypt      n/a
src/crypto/helper.ts  4     createHash  sha256

Files scanned: 6
Call sites: 3
Ignored (cupel: ignore): 0
By algorithm:
  n/a: 1
  sha1: 1
  sha256: 1
By primitive:
  createHash: 2
  scrypt: 1
Skipped: 0
```

`--report` widens the scan to signatures, encryption, key exchange and key derivation, grouped by family, with bare algorithm names (comments, constants) listed separately as mentions:

```
$ cupel --report
Crypto call sites: 6 in 6 files (bare mentions: 2, ignored: 0)

By risk family:
  public-key: 2
  symmetric: 1
  hash: 2
  kdf: 1

public-key (2):
  src/app/signing.ts:3  generateKeyPair  ed25519  [signature]
  src/app/signing.ts:6  createSign  rsa-sha256  [signature]

symmetric (1):
  src/app/encrypt.ts:4  createCipheriv  aes-256-gcm  [encryption]

hash (2):
  src/app/digest.ts:3  createHash  sha1  [hash]
  src/crypto/helper.ts:4  createHash  sha256  [hash]

kdf (1):
  src/app/password.ts:3  scrypt  scrypt  [key-derivation]

Mentions (algorithm named, no call on that line; not counted above):
  src/app/notes.ts:1  ed25519  [public-key]
  src/app/notes.ts:1  rsa  [public-key]
```

`--check` fails when a call site sits outside the allowed places. Here `cupel.config.json` allows `src/crypto`, so only the helper passes:

```
$ cupel --check
src/app/digest.ts:3  createHash  sha1  [hash]
src/app/encrypt.ts:4  createCipheriv  aes-256-gcm  [symmetric]
src/app/password.ts:3  scrypt  scrypt  [kdf]
src/app/signing.ts:3  generateKeyPair  ed25519  [public-key]
src/app/signing.ts:6  createSign  rsa-sha256  [public-key]
(exit code 1)
```

Moving off RSA? Step-by-step guides: [replace RS256 JWTs](https://sproultech.com/rsa-exit/replace-rs256-jwt), [find every RSA use](https://sproultech.com/rsa-exit/find-rsa-in-code), and the [RSA exit plan](https://sproultech.com/rsa-exit).

Narrow the check to what you are migrating off. `--forbid <alg>` and `--forbid-family <family>` are repeatable, and either one matching is a failure:

```
$ cupel --check --forbid-family public-key --forbid sha1
src/app/digest.ts:3  createHash  sha1  [hash]
src/app/signing.ts:3  generateKeyPair  ed25519  [public-key]
src/app/signing.ts:6  createSign  rsa-sha256  [public-key]
(exit code 1)
```

`--forbid rsa` only matches the exact string `rsa`. To catch every RSA form (`rsa-sha256`, `RS256`/`PS256`, `rsa-oaep`, `rsa-pss`, `sha256WithRSAEncryption`, and `publicEncrypt`/`privateDecrypt`, which imply RSA), use `--forbid-rsa`. It ORs with `--forbid` and `--forbid-family`. In the fixtures the `ed25519` key passes and only the `RSA-SHA256` signer fails:

```
$ cupel --check --forbid-rsa
src/app/signing.ts:6  createSign  rsa-sha256  [public-key]
(exit code 1)
```

### Flags

| Flag | Meaning |
| --- | --- |
| (none) | Inventory of hash call sites (`createHash`, `createHmac`, `subtle.digest`, `pbkdf2` ...) |
| `--crypto` | Widen to signatures, encryption, key exchange, key derivation |
| `--report` | Human summary of the wide scan by family (implies `--crypto`) |
| `--json` | Machine-readable output |
| `--no-mentions` | Leave bare algorithm-name mentions out of the wide scan |
| `--check` | Exit 1 if a call site sits outside the allowed dirs/files (implies `--crypto`) |
| `--allow <dir>` | Directory where crypto calls are expected, repeatable |
| `--allow-file <path[:line]>` | One file, or one line of it, where calls are allowed, repeatable |
| `--forbid <alg>` | With `--check`, fail only on this algorithm, repeatable |
| `--forbid-family <family>` | With `--check`, fail only on this family (`public-key`, `symmetric`, `hash`, `kdf`), repeatable |
| `--forbid-rsa` | With `--check`, fail on any RSA form: `rsa`, `rsa-sha256`, `RS256`/`PS256`, `rsa-oaep`, `rsa-pss`, `sha256WithRSAEncryption`, `publicEncrypt`/`privateDecrypt` |
| `--config <file>` | Config file (default `./cupel.config.json`) |

Exit codes: 0 ok, 1 violations or scan errors in `--check`, 2 bad usage.

Suppress a single site with a comment containing `cupel: ignore` on the same line or the line above. Ignored sites are counted in the summary.

### Config

`cupel.config.json` in the directory you run from. Command-line flags replace the same key.

```json
{
  "allowDirs": ["src/crypto"],
  "allowFiles": ["src/legacy/password.ts"],
  "forbid": [],
  "forbidFamilies": [],
  "forbidRsa": false,
  "paths": ["src"]
}
```

`allowDirs` is where your crypto helper module lives. With no `--forbid`, `--forbid-family` or `--forbid-rsa` (`"forbidRsa": true`), every call site outside the allowances fails the check.

## CI

GitHub Actions step:

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: 20
- run: npx github:1Aa1k/cupel --check
```

## Limits

Cupel is line-based pattern matching, not a parser. It does not build a syntax tree or follow data flow. In practice:

- A match inside a comment or a string literal counts as a finding.
- The algorithm argument is only looked for in the few lines after the opening parenthesis. A call split oddly across lines can be missed or misread.
- An algorithm built from strings or passed through a variable is reported as `dynamic`, never resolved.
- Aliased imports are only followed for `node:crypto` named imports and requires. A function re-exported or wrapped by another module is not seen.
- `crypto.sign` / `crypto.verify` take their algorithm from the key, so they read `dynamic`. A hint is added when the file names exactly one public-key algorithm.
- A "mention" is an algorithm name on a line with no call finding. It is a pointer, not a call site.
- JWT algorithms are only read from `alg:` / `algorithm:` / `algorithms: [...]` string literals near jose and jsonwebtoken calls.
- Files with a NUL byte, files over 2 MB, and files with a line over 20,000 characters (minified bundles) are skipped and listed as skipped. Symlinks are not followed. `node_modules`, `dist`, `build`, `coverage` and `.next` are not scanned.
- Only `.ts .tsx .js .jsx .mjs .cjs .mts .cts` files are read.

Treat a pass as "no known pattern found", not as proof that no crypto call exists.

## Tests

```sh
npm test    # node --test test/*.test.mjs
```

---

Made by SproulTech (https://sproultech.com/crypto-agility)

MIT licensed.
