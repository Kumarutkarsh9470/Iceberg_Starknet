# IcebergAccount (Cairo)

A Starknet account contract for an AI agent's wallet. The agent holds a **session key** that can do one thing:
send allowed ERC-20 tokens to allowed recipients, within per-payment and daily limits, paying at most a capped fee.
Everything else belongs to the **owner** (your normal Starknet wallet account, such as Argent or Braavos), and
anything that gives the agent more power waits behind a delay that an optional **guardian** can watch.

The contract is the on-chain half of Iceberg. The off-chain half (the access layer) decides whether a payment the
model proposes is what the user asked for. This contract makes sure that even a fully compromised agent process
cannot move more than the limits the owner set, or send to anyone not on the owner's list.

Not audited. Testnet only.

## Built on

Started from the Agent Account in [keep-starknet-strange/starknet-agentic](https://github.com/keep-starknet-strange/starknet-agentic)
(MIT, commit `c05a273`; see [NOTICE](NOTICE)). That account has one session policy: one token, one spending cap,
one allowed contract. IcebergAccount adds:

| | starknet-agentic Agent Account | IcebergAccount |
|---|---|---|
| Recipient allowlist | no | every transfer, every call of a multicall |
| Limits | one token, one cap | per token: per-payment limit and daily limit (UTC day) |
| What the session key may call | the allowed contract | only `transfer(recipient, amount)` on a token with limits, plus four power-removing calls on itself |
| Fee cap for session transactions | no | per transaction and per day, in fri (STRK) |
| Freeze and guardian | no | owner or guardian freezes at once; only the owner unfreezes, behind the delay |
| Delay on loosening | no | power-adding changes queue for `delay`; tightening is immediate |

`approve`, `transfer_from`, `increase_allowance` and every other selector are refused for the session key, so an
approve-then-transfer_from pair cannot get around the allowlist.

The two accounts under a compromised session key, on devnet with the same limits:
`tests/benchmarks/starknet/onchain_compare.py`, results and caveats in [`docs/starknet.md`](../../docs/starknet.md) §5.

## Rules

**Session-key transactions** (`__validate__`, then re-checked in `__execute__`):

- signature `[session_public_key, r, s]`, ECDSA on the Stark curve over the transaction hash
- version 3 only (or its query version for fee estimation), no paymaster data, no account deployment data
- a session key is set, not expired, and the account is not paused
- 1 to 8 calls, each either
  - `transfer(recipient, amount)` on a token whose limits are set, with `recipient` on the allowlist,
    `0 < amount <= per_tx`, or
  - a call on this account to `pause`, `revoke_session`, `lower_token_limits` or `lower_fee_limits`
- the transaction's fee bound (every resource's `max_amount * max_price_per_unit`, plus `tip * L2 max_amount`)
  is within the per-transaction fee cap and the remaining daily fee cap. The bound is **charged to the daily fee
  counter in `__validate__`**, because a transaction that reverts in `__execute__` still pays its fee and keeps the
  state written in validation. An injected agent sending transactions that revert therefore cannot drain the account
  through fees either.
- in `__execute__`, each transfer adds to that token's daily total and fails over the daily limit; a token whose
  `transfer` returns a value other than `true` (such as `false`) fails the transaction; an empty return is accepted.
- `__validate_declare__` always fails; there is no `__validate_deploy__` (deploy through the Universal Deployer).

**Owner** (calls from the owner account):

- power-removing, immediate: `pause`, `revoke_session`, `remove_recipient`, `lower_token_limits`,
  `lower_fee_limits`, `set_delay` to a longer delay
- power-adding: `set_session`, `add_recipient`, `set_token_limits`, `set_fee_limits`, `unpause`, `set_guardian`,
  `set_delay` to a shorter delay, `owner_call` (any call made by the account), `transfer_ownership`.
  Direct only while `delay == 0`; otherwise `queue_call(selector, calldata, slow)` and, once due,
  `execute_queued(id, selector, calldata)` with the same data (checked by Poseidon hash). A queued call is due at
  the later of its original time and `queued_at + current delay` (times 7 for a slow call), so raising the delay
  also holds back calls already queued.

**Guardian** (optional): `pause`, `lower_token_limits`, `lower_fee_limits`, and `cancel_queued` for normal queued
calls. With a guardian set, the owner cannot cancel queued calls (a stolen owner key must not cancel the real
owner's changes). Slow calls (7 × delay) cannot be cancelled by anyone, so a hostile guardian cannot block the owner
forever.

**Signatures for messages** (`is_valid_signature`, SNIP-6): forwarded to the owner account; the session key cannot
sign messages. An owner without SNIP-6 gives "not valid".

## Limits of this design

- A stolen **owner** key wins after at most 7 × delay: the guardian can freeze and cancel normal queued calls, which
  buys time, but there is no guardian-led recovery. Choose a delay you can react within, and protect the owner
  wallet as the real account.
- A stolen **session** key can do what the agent can: pay allowlisted recipients up to the limits and spend up to
  the daily fee cap. Limits are the bound, not detection.
- Limits count tokens, not value. STRK and ETH on Starknet are ERC-20 contracts and get their own limits.
- Fee caps count the bound the transaction declares, not the fee finally charged (which is lower, see the devnet
  check), so the cap is conservative.
- The daily windows are UTC days of block time; a burst around midnight can use two days' limits.
- The new delay starts at 0 so the owner can configure the account; set a delay when setup is done.

## Build and test

Tested with Scarb 2.22.0 (Cairo 2.22, Sierra 1.10.0), Starknet Foundry 0.65.0, universal-sierra-compiler 2.12.0,
starknet-devnet 0.12.0 (RPC 0.10.2), OpenZeppelin cairo-contracts v3.0.0, starknet-py 0.30.0. Foundry and devnet
have no Windows builds; on Windows use WSL. Starknet Sepolia (0.14.4) accepts only Sierra 1.10.0 in a declaration:
the class built with Scarb 2.14.0 (Sierra 1.7.0) was refused, so the toolchain was moved to Scarb 2.22.0.

```sh
scarb build                  # target/dev/*.contract_class.json, *.compiled_contract_class.json
snforge test                 # unit and fuzz tests (fuzz: 256 runs each, Scarb.toml)
scarb fmt --check
```

Real-protocol check against devnet (needs starknet-py; uses only devnet's public test accounts):

```sh
starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET
python scripts/devnet_check.py target/dev
```

Results on 2026-12-25 (Scarb 2.22.0 build): `snforge test` 105 passed (99 unit, 6 fuzz × 256 runs); devnet check 11 of 11 passed:
deployment through the Universal Deployer, a session transfer, refusals in validation (recipient, per-payment
limit, fee cap), a revert in `__execute__` keeping the charged fee bound, actual fee below the bound.

## The build the app deploys

The app never compiles. `artifacts/` holds the build it deploys, written by `build_artifact.py` (Scarb 2.22.0):

```sh
python build_artifact.py              # runs `scarb build` here, then writes artifacts/
python build_artifact.py TARGET_DEV   # from a build already made (target/dev, or $SCARB_TARGET_DIR/dev)
```

- `artifacts/IcebergAccount.contract_class.json`: the Sierra class without its debug info (that part is not in the
  class hash and names the build folder's statements, so two builds in different folders would differ there)
- `artifacts/IcebergAccount.compiled_contract_class.json`: the CASM, needed once to declare the class
- `artifacts/IcebergAccount.json`: the source hashes, the Scarb version and the class hash

`tests/unit/test_starknet/test_contract_artifact.py` fails when a source changed without a rebuild, or the shipped
class does not hash to the recorded value. Two builds made from the same sources in different folders on
2026-12-25 gave byte-identical `artifacts/` files (class `0x04ce8f59...afaef`).

starknet-py 0.30.0 cannot read the CASM hints Cairo 2.22 writes (negative immediates), so the declaration helpers
compute the compiled class hash without the hints (`compiled_class_hash` in `src/starknet_wallet/deploy.py`). The
hash covers only the entry points and the bytecode; on the Scarb 2.14.0 build both ways gave the same hash, and the
sequencer compiles the Sierra class itself and refuses a declaration whose hash differs.

The admin panel deploys this class through the Universal Deployer in the owner's own Starknet wallet
(`src/iceberg_engine/admin_starknet.py`). The class must be declared on the network first, once per network: the
panel checks that and refuses to build a deployment of an undeclared class.

This class is declared on Starknet Sepolia. On 2026-12-25 `scripts/sepolia_e2e.py` used it for a deployment, a
payment, raw session-key refusals, a verified read and a pause, with a throwaway owner account (13 of 13 steps
passed). The run is recorded in `deployments/sepolia_e2e.json` and described in `docs/starknet.md` §7.

## Files

- `src/account.cairo`: the account
- `src/interfaces.cairo`: `IIcebergAccount`, `TokenInit`, `QueuedCall`
- `src/mocks.cairo`: test-only contracts (an ERC-20 with public mint, a token whose transfer returns false, an
  owner account for SNIP-6 forwarding)
- `tests/`: snforge tests; `scripts/devnet_check.py`: the devnet check
- `build_artifact.py`, `artifacts/`: the build the app deploys (above)
