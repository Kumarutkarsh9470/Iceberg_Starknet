# Release integrity (roadmap 6.5)

Run these from `source/` after `cargo xtask all` has put the installers in a release folder (`DIST` below).

| Step | Command | Output |
|---|---|---|
| SBOM | `python packaging/release/sbom.py --out DIST/sbom.cdx.json` | CycloneDX 1.5 SBOM: every pinned Python, Rust and npm dependency from the lock files (purl and registry checksum), and the Prompt Guard weights' SHA-256. No network. |
| Vulnerability scan | `python packaging/release/audit.py --out DIST/audit.json` | `pip-audit` (Python locks), `cargo audit` (RustSec, each Cargo.lock) and `npm audit --omit=dev` (each Node package). Exits 1 on a finding, or when a tool is missing (`--allow-missing-tools` reports it as "not run", never as clean). |
| Update metadata and provenance | `python packaging/release/release_meta.py manifest DIST --version V --sbom DIST/sbom.cdx.json --audit DIST/audit.json --out DIST/release.json` | Version, channel, each file's size and SHA-256, the SBOM and audit digests, and an in-toto / SLSA v1 provenance statement: commit, clean or dirty tree, toolchains, `SOURCE_DATE_EPOCH`. |
| Sign | `python packaging/release/release_meta.py sign DIST/release.json --key iceberg-release.pem` | `release.json.sig`: Ed25519 over the exact bytes. |
| Verify (anyone) | `python packaging/release/release_meta.py verify DIST/release.json --pub iceberg-release.pub --dist DIST --previous-version OLD` | Checks the signature, every digest, and that the version does not go backwards (no rollback). |

Make the signing key once, on an offline machine: `release_meta.py keygen iceberg-release.pem`. Set
`ICEBERG_RELEASE_KEY_PASSWORD` to encrypt it. Publish only `iceberg-release.pem.pub`. Never commit the private key.

The installers are reproducible enough for this to mean something. xtask pins `SOURCE_DATE_EPOCH`, uses `--locked`,
and uses remap path prefixes (see `xtask/src/main.rs`, `Repro`). The provenance records whether the tree was dirty.
Sign only clean builds.

## Not covered here

- **Code signing of the installers.** Windows Authenticode needs an EV or OV code-signing certificate. macOS needs a
  Developer ID certificate plus notarization (`notarytool`). Linux packages use the distribution's signing.
  These need the publisher's certificates. Until they exist, the Ed25519-signed `release.json` is the integrity
  check, and the operating system will warn about an unsigned publisher.
- **An in-app updater.** No auto-updater exists yet. `release_meta.verify` is the check it must run before it
  installs anything: signature, digest, no rollback, with the public key built into the app.
- **CI.** Run the same four steps in the release job, and keep the signing step on a protected runner or offline.
