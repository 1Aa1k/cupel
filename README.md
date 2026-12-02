# Cupel

Find every crypto call in your JS/TS, Python, Go and Java codebase so you can swap any algorithm fast: hashes, signatures, encryption.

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

By quantum status:
  vulnerable: 2
  weak: 1
  safe: 3

public-key (2):
  src/app/signing.ts:3  generateKeyPair  ed25519  [signature]  quantum:vulnerable
  src/app/signing.ts:6  createSign  rsa-sha256  [signature]  quantum:vulnerable

symmetric (1):
  src/app/encrypt.ts:4  createCipheriv  aes-256-gcm  [encryption]  quantum:safe

hash (2):
  src/app/digest.ts:3  createHash  sha1  [hash]  quantum:weak
  src/crypto/helper.ts:4  createHash  sha256  [hash]  quantum:safe

kdf (1):
  src/app/password.ts:3  scrypt  scrypt  [key-derivation]  quantum:safe

Mentions (algorithm named, no call on that line; not counted above):
  src/app/notes.ts:1  ed25519  [public-key]  quantum:vulnerable
  src/app/notes.ts:1  rsa  [public-key]  quantum:vulnerable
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
| `--forbid-quantum-vulnerable` | With `--check`, fail on any quantum-vulnerable algorithm; ORs with the other `--forbid` flags |
| `--cbom` | Print a CycloneDX 1.6 CBOM (JSON) of the algorithms found (implies `--crypto`) |
| `--sarif` | Print SARIF 2.1.0 for GitHub code scanning (implies `--crypto`) |
| `--write-baseline <file>` | Write the current findings to a baseline file and exit 0 |
| `--baseline <file>` | With `--check`, fail only on findings not in the baseline |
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
  "forbidQuantumVulnerable": false,
  "baseline": "cupel-baseline.json",
  "paths": ["src"]
}
```

`allowDirs` is where your crypto helper module lives. With no `--forbid`, `--forbid-family` or `--forbid-rsa` (`"forbidRsa": true`), every call site outside the allowances fails the check.

## Quantum labels

Every call site and mention carries a `quantum` field, shown in `--report` ("By quantum status") and in `--json`:

| Label | Meaning | Examples |
| --- | --- | --- |
| `vulnerable` | Broken by a large quantum computer | RSA (all forms), DSA, ECDSA, EdDSA/Ed25519, DH, ECDH, X25519, `publicEncrypt`/`privateDecrypt`, JWT `RS*`/`PS*`/`ES*`/`EdDSA` |
| `safe` | No known quantum break at this size | ML-KEM, ML-DSA, SLH-DSA (and Kyber, Dilithium, SPHINCS+), SHA-2/SHA-3/BLAKE with 256+ bit output, AES-192/256, ChaCha20, HMAC-SHA2, scrypt, argon2, bcrypt, PBKDF2, HKDF |
| `weakened` | Reduced margin under Grover | AES-128, SHA-224, RIPEMD-160 |
| `weak` | Classically weak, quantum aside | MD4, MD5, SHA-1, DES/3DES, RC4, Blowfish |
| `unknown` | Algorithm is `dynamic` or not in the table | `createHash(name)` |

The table is one exported map (`QUANTUM_BY_ID` in `src/quantum.mjs`). The public-key dates come from [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final): quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed after 2035.

`--check --forbid-quantum-vulnerable` fails on every `vulnerable` site. It ORs with `--forbid`, `--forbid-family` and `--forbid-rsa`, and can be set in the config as `"forbidQuantumVulnerable": true`. Post-quantum algorithms stay in the `public-key` family, so `--forbid-family public-key` also flags them; use `--forbid-quantum-vulnerable` to gate on risk.

## CBOM (CycloneDX 1.6)

`cupel --cbom src > cbom.json` prints a [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) Cryptography Bill of Materials. One `cryptographic-asset` component per unique algorithm (`assetType: "algorithm"`), with `algorithmProperties` (`primitive`, `cryptoFunctions`, and `parameterSetIdentifier`, `curve`, `mode`, `padding`, `classicalSecurityLevel`, `nistQuantumSecurityLevel` where the name states or implies them) and `evidence.occurrences` listing each call site's file and line. The quantum label rides along as the `cupel:quantum` property. Call sites whose algorithm is `dynamic` have nothing to list; their count is in `metadata.properties` as `cupel:unresolvedCallSites`. Bare mentions are not included. The test suite validates the output against the official CycloneDX 1.6 JSON schema (Apache-2.0, copied to `test/schemas/`).

## SARIF and GitHub code scanning

`cupel --sarif` prints SARIF 2.1.0. Rules are `cupel.<family>.<quantum>`; each result has a relative file URI and start line, level `warning` for quantum-vulnerable or weak algorithms and `note` otherwise, and a line-number-free fingerprint so alerts survive code moving. With `--check` (and any `--forbid*` / `--baseline` flags) only the findings that `--check` would fail are emitted, and the exit code is 1 when there are any; without `--check` every call site is emitted.

```yaml
name: cupel
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx github:1Aa1k/cupel --sarif --check --forbid-quantum-vulnerable > cupel.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: cupel.sarif
```

## Baseline gate

Adopt the check on a codebase that already has findings without fixing them all first:

```sh
cupel --write-baseline cupel-baseline.json src      # accept what is there today
cupel --check --forbid-quantum-vulnerable --baseline cupel-baseline.json src   # fail only on new findings
```

Each finding is fingerprinted from file + primitive + algorithm + the whitespace-normalised text of its line, never the line number, so moved or re-indented code stays matched. Matching is one-for-one: a copy-pasted duplicate of a baselined call is new, and so is the same call in another file. Fingerprints are hashes, so the baseline file holds no source text. `"baseline": "<file>"` in `cupel.config.json` does the same as `--baseline`. A baseline that is not valid JSON of the expected shape (`{"version": 1, "findings": [{"fingerprint": "<32 hex>", ...}]}`) is rejected with exit code 2. Commit the baseline and shrink it over time by regenerating it.

## CI

GitHub Actions step:

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: 20
- run: npx github:1Aa1k/cupel --check
```

## Languages

The language is picked by file extension. Every language reports the same fields, families and quantum labels, so `--check`, `--forbid-rsa`, `--forbid-quantum-vulnerable`, `--cbom`, `--sarif` and the baseline gate work unchanged on a mixed repo.

| Language | Extensions | Recognised |
| --- | --- | --- |
| JS / TS | `.ts .tsx .js .jsx .mjs .cjs .mts .cts` | `node:crypto`, Web Crypto `subtle`, `jsonwebtoken` / `jose` |
| Python | `.py` | `hashlib`, `hmac`, `cryptography.hazmat` (rsa, ec, ed25519, x25519, padding, Cipher, AESGCM, ChaCha20Poly1305, PBKDF2HMAC, Scrypt, HKDF), PyJWT `jwt.encode` / `jwt.decode` `algorithm=`, pycryptodome `Crypto.*` |
| Go | `.go` | `crypto/sha1 sha256 sha512 md5`, `sha3`, `hmac`, `rsa`, `ecdsa`, `ed25519`, `ecdh`, `elliptic`, `aes`, `cipher.NewGCM`, `crypto/mlkem`, `golang.org/x/crypto` (argon2, scrypt, pbkdf2, hkdf, bcrypt, chacha20poly1305), golang-jwt `SigningMethodRS256` etc. |
| Java | `.java` | `MessageDigest`, `Mac`, `Signature`, `Cipher`, `KeyPairGenerator`, `KeyAgreement`, `KEM`, `KeyGenerator`, `SecretKeyFactory` `.getInstance("...")`, jjwt `SignatureAlgorithm.RS256` and `Jwts.SIG.RS256` |

Skipped directories: `node_modules`, `.next`, `dist`, `build`, `coverage`, `.git`, `venv`, `.venv`, `__pycache__`, `vendor`, `target`. The `cupel: ignore` comment marker works in every language (`# cupel: ignore` in Python, `// cupel: ignore` elsewhere).

## Limits

Cupel is line-based pattern matching, not a parser. It does not build a syntax tree or follow data flow. In practice:

- A match inside a comment or a string literal counts as a finding.
- The algorithm argument is only looked for in the few lines after the opening parenthesis. A call split oddly across lines can be missed or misread.
- An algorithm built from strings or passed through a variable is reported as `dynamic`, never resolved.
- Aliased imports are only followed for `node:crypto` named imports and requires. A function re-exported or wrapped by another module is not seen.
- `crypto.sign` / `crypto.verify` take their algorithm from the key, so they read `dynamic`. A hint is added when the file names exactly one public-key algorithm.
- A "mention" is an algorithm name on a line with no call finding. It is a pointer, not a call site.
- JWT algorithms are only read from `alg:` / `algorithm:` / `algorithms: [...]` string literals near jose and jsonwebtoken calls.
- Files with a NUL byte, files over 2 MB, and files with a line over 20,000 characters (minified bundles) are skipped and listed as skipped. Symlinks are not followed. `node_modules`, `dist`, `build`, `coverage` and `.next` are not scanned (see the last bullet for the other languages).
- Quantum labels come from the algorithm name only. Key sizes, curves and parameters that are not in the name are not seen (`generateKeyPair("rsa")` is `vulnerable` at any modulus length; bare `AES-GCM` from Web Crypto is `unknown`). A `dynamic` algorithm is `unknown`, never guessed. A `safe` label means the name carries no known quantum break, not that the call is used correctly.
- The CBOM lists algorithms found by name; it is an inventory, not a certified assessment, and carries no certificate or key material.
- Baseline fingerprints change when the text of the call line changes, so an edited line reads as new.
- Only the extensions in the Languages table are read. Python, Go and Java do not follow aliased imports (`from hashlib import sha256`, `import sha "crypto/sha256"`); Go and Python selectors must appear as written (`sha256.Sum256(`, `hashlib.sha256(`). Java only resolves string-literal algorithm names; constants and variables read `dynamic`. `venv`, `.venv`, `__pycache__`, `vendor` and `target` are not scanned either.

Treat a pass as "no known pattern found", not as proof that no crypto call exists.

## Tests

```sh
npm test    # node --test test/*.test.mjs
```

---

Made by SproulTech (https://sproultech.com/crypto-agility)

MIT licensed.
