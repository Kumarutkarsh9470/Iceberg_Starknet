# Security policy

Iceberg holds keys and moves money, so we treat security reports as our top priority.

## Supported versions

There is no release yet: fixes go to the default branch. The software runs on testnets only (Ethereum Sepolia,
Starknet Sepolia) and is not audited. Reports against testnet builds are welcome: the same code would move real funds
on a mainnet.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through the repository's security advisory form ("Report a
vulnerability"). If that form is not available, contact the maintainers privately; never post the details in public.

Please include:
- the version, or the commit (`git rev-parse HEAD`), and your platform;
- what an attacker can do and what they need (for example: a crafted email, a document, a pasted address, a
  malicious RPC peer, local access);
- steps or a proof of concept. Use a testnet (Sepolia, Starknet Sepolia) or a local chain (anvil, starknet-devnet),
  never someone else's funds.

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
- IcebergAccount (Cairo) issues: a session-key transaction that pays a recipient off the allowlist, exceeds a
  token limit or the fee caps, makes a call other than an allowed transfer or one of the four power-removing
  calls, or runs while paused or expired; a way around the delay on power-adding changes; a guardian that can add power.
- Verified reads: a storage proof, block header or header chain that `starknet_wallet/proofs.py` accepts but that
  does not match the chain, or a value shown as proven that was not.
- Owner page and admin login: a way to make the owner's wallet sign calls other than those listed, or to log in
  as the admin without the owner account's signature.
- Signer and key storage: at-rest encryption, the session key.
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
