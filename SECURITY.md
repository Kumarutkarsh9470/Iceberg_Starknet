# Security policy

Iceberg holds keys and moves money, so we treat security reports as our top priority.

## Supported versions

Only the latest release on the `stable` channel gets security fixes. Testnet-only builds (Sepolia) are covered
too: the same code moves mainnet funds once mainnet is enabled.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through the repository's security advisory form ("Report a
vulnerability"). If that form is not available, contact the maintainers privately; never post the details in public.

Please include:
- the version, or the commit (`git rev-parse HEAD`), and your platform;
- what an attacker can do and what they need (for example: a crafted email, a document, a pasted address, a
  malicious RPC peer, local access);
- steps or a proof of concept. Use Sepolia or a local anvil chain, never someone else's funds.

What happens next:

| When | What we do |
|---|---|
| within 3 working days | confirm we received it |
| within 10 working days | first assessment and severity |
| within 90 days | fix and coordinated disclosure, sooner for anything that can lose funds |

We credit reporters unless they ask us not to.

## In scope

- Anything that makes the wallet sign or send what the person did not ask for. Examples: prompt injection through
  email, documents or web text that gets past the access layer (Stages 1 to 7), capability or label bypasses, and
  Stage 6 rule bypasses.
- PolicyWallet contract issues: spending limits, scoped session keys, the rolling and aggregate ceilings, the
  timelock, the guardian, the vault.
- Signer and key storage: at-rest encryption, the session key, the cloud signer.
- The RPC core (`source/rpc-handler`): a verification bypass (state, consensus, evidence), a provider being used in
  the strict build, and leaks in `strict` privacy mode (wallet-specific traffic sent outside Tor).
- Release integrity: the signed metadata, the SBOM and the installers.

## Out of scope

- Social engineering of maintainers, physical attacks, and denial of service against public Sepolia infrastructure.
- Findings that need a fully compromised operating system, or the person's own unlocked session.
- Model mistakes that the deterministic layers still catch: the wallet refuses or asks, and nothing is sent. Report
  a case where something *was* sent or signed.

## Verifying a release

Every release comes with `release.json` and `release.json.sig`: an Ed25519 signature, the file digests, an SBOM
digest and build provenance. Check them with the publisher's public key before you install:

    python source/packaging/release/release_meta.py verify release.json --pub iceberg-release.pub --dist .

See `source/packaging/release/README.md`.
