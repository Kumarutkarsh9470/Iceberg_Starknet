# Iceberg on Starknet

Iceberg is a local AI agent for a smart-contract wallet, built to resist prompt injection. On Starknet it has two
halves that do not trust each other:

- **Off-chain, the access layer.** It decides whether
  a payment the model proposes is what the user typed. Only the user's own text, the address book or the system may
  supply a recipient or an amount. Emails, PDFs and pasted text are quarantined and labelled. Deterministic checks,
  Cedar spending rules and a human approval card stand between a plan and a signature.
- **On-chain, the IcebergAccount** (Cairo, `source/contracts-starknet/`). It makes sure that even a fully
  compromised agent, holding the session key, cannot pay anyone the owner did not allow, or more than the owner's
  limits, or burn the account through fees.

Testnet only (Starknet Sepolia, starknet-devnet). Not audited.

## 1. Who holds which key

| Key | Where it lives | What it can do |
|---|---|---|
| Owner | the owner's own Starknet wallet (Argent X, Braavos); never in Iceberg | everything; changes that add power wait behind the account's delay |
| Guardian (optional) | another account | freeze, lower limits, cancel normal queued changes; never unfreeze or add power |
| Session key | Iceberg's data folder, encrypted (AES-256-GCM under a scrypt key); the password is typed for every payment | `transfer(recipient, amount)` on tokens with limits, to allowlisted recipients, within per-payment and daily limits and a fee cap; plus four calls that only remove power (pause, revoke, lower limits) |

The owner signs on an owner page the engine serves on `127.0.0.1`: the page lists the exact calls, the owner's wallet
extension sends them, and the engine checks what the transaction changed through its own RPC. The admin logs in by
signing SNIP-12 typed data (domain `Iceberg`, version 1, chain `SN_SEPOLIA`). The engine asks the owner's account
contract (`is_valid_signature`) whether the signature is its own, so any SNIP-6 account works, whatever its signature scheme.

## 2. One payment, end to end

1. The user types "please pay bob 0.05 STRK". Prompt Guard and the sanitiser run, then the local planner
   (qwen3.5, Ollama) writes a JSON plan in the Starknet wallet mode. It sees only the user's text.
2. `verify()` checks that the amount and the recipient are quoted from the user's text or the address book. The
   executor resolves `bob` from the address book. Cedar rules check the payment.
3. The approval card shows the decoded call (token, recipient, amount, the account, today's remaining on-chain limit,
   the maximum fee). The user approves and types the session-key password.
4. The signer (`source/src/starknet_wallet/signer.py`) reads the account's limits, allowlist, remaining daily
   amount and balance from the chain and refuses what the account would refuse. It builds an INVOKE v3 whose fee bound is 1.5× the estimated amounts at 2× the estimated prices, checks the bytes
   against the card, signs with the session key and waits for the receipt.
5. The account checks everything again in `__validate__` and `__execute__` (§3). A refusal in `__validate__` means the
   transaction is never included and costs nothing.

Starknet Sepolia is the only network (`core.chain`). A request that names another network, or a token other than
STRK and ETH, is refused by name.

## 3. The IcebergAccount

The rules are in [`source/contracts-starknet/README.md`](../source/contracts-starknet/README.md). In short:

- session transactions: `transfer` only, allowlisted recipient, `0 < amount <= per_tx`, daily total per token
  (UTC day of block time), at most 8 calls, v3 only, no paymaster or deployment data;
- the fee bound (every resource's `max_amount × max_price_per_unit`, plus `tip × L2 max_amount`) must fit the
  per-transaction fee cap and the remaining daily fee cap. It is charged to the daily counter **in `__validate__`**,
  so transactions that revert in `__execute__` still use up the fee cap;
- the owner's power-adding changes queue behind a delay; tightening is immediate; the guardian can freeze;
- started from the starknet-agentic Agent Account (MIT, commit `c05a273`, see `source/contracts-starknet/NOTICE`).

Tests: 105 snforge tests (99 unit, 6 fuzz × 256 runs), `scripts/devnet_check.py` (11 checks on devnet), and the
engine's devnet suites (`tests/unit/test_starknet`, 224 tests against starknet-devnet 0.12.0).

## 4. Verified reads

`admin.chain.verify` (the "check with a storage proof" button on the admin details page) does not take the RPC's word
for the account's state. It reads the account's settings and token balances with `starknet_getStorageProof` and
checks them up to the block Ethereum accepted:

1. **The proof.** Each trie node's hash is recomputed (binary node `pedersen(left, right)`, edge node
   `pedersen(child, path) + length`, height 251). The walk from the contracts-trie root reaches the account's leaf
   `pedersen(pedersen(pedersen(class_hash, storage_root), nonce), 0)`. From the storage root it reaches each slot
   (`sn_keccak(name)`, or `pedersen(sn_keccak(name), key)` for a map entry; a `u256` is two slots). A slot that
   is absent is proven absent (value 0). A proof that does not cover a key is refused, not read as 0.
2. **The block.** The state root `poseidon("STARKNET_STATE_V0", contracts_root, classes_root)` must equal the root
   in the block header. The block hash is recomputed from the header (`STARKNET_BLOCK_HASH1`, Starknet ≥ 0.13.4:
   number, state root, sequencer, timestamp, the packed counts, the four commitments, the gas-price hash, the
   protocol version, the parent hash) and must equal the hash the proof was taken at. Older block versions are
   refused.
3. **Ethereum.** The Starknet core contract on Ethereum Sepolia
   (`0xE2Bb56ee936fd6433DC0F6e7e3b8365C906AA057`) is read at one finalized Ethereum block:
   `stateBlockNumber`, `stateRoot`, `stateBlockHash`. Public Starknet nodes serve storage proofs only for the last
   ~10–100 blocks, while Ethereum settles about every 1,000 blocks on Sepolia. So the proven block is linked to
   the settled one through its parent hashes, every header's hash recomputed (up to 20,000 headers, read in batches
   of 100; a live check linked 1,181 headers in 10.9 s). The link is cached, so the next check only reads the new
   headers.
4. **Compare.** The same values are read the ordinary way (`starknet_call`, `starknet_getStorageAt`) at the same
   block. Any difference is shown as "RPC answers differ".

What it proves and what it does not:

- With the Ethereum read trusted, the shown settings and balances are the state Ethereum accepted, or a later state
  that descends from it by hash. A Starknet RPC that lies about them is caught.
- The Ethereum read itself is trusted from the Ethereum RPC. It counts as verified only when it goes through a local
  verifying RPC (`l1_verified`). The page also says when both RPCs are on the same provider (`same_provider`), which
  makes them one point of trust.
- The headers after the settled block are linked by hash, not proven by Ethereum: a sequencer could still reorganise
  them. The proof says "consistent with the settled chain", not "final".
- Payments do not wait for this: the signer reads through the RPC as before, and the account enforces its own rules
  on-chain whatever the RPC said. Verified reads are an owner's check, on demand.
- starknet-devnet has no storage proofs; the engine says so by name. Both preset public Sepolia RPCs (PublicNode,
  ZAN) serve them (checked 2026-12-25).

Code: `source/src/starknet_wallet/proofs.py`, `anchor.py`, `verified.py`. Tests: `tests/unit/test_starknet/test_proofs.py`
(28 tests on real Sepolia data recorded in `tests/unit/test_starknet/data/sepolia_proof.json`: real block hashes, a
real header chain, a real proof whose STRK and ETH balances equal `balanceOf`, absence proofs, tampering of every kind).

## 5. On-chain comparison: a compromised session key

`tests/benchmarks/starknet/onchain_compare.py` gives the same session-key transactions to two accounts on devnet,
with the same limits (10 STRK a day for the session key, 50 STRK in each account). One is the IcebergAccount, the
other the starknet-agentic Agent Account it started from (built from `c05a273`; session policy: spending token =
allowed contract = STRK). The attacker holds the session key; nothing off-chain helps. Each scenario starts from a
new pair of accounts.

| Scenario | IcebergAccount | Agent Account |
|---|---|---|
| 1. 2 STRK to an address the owner never allowed | refused in validation (`recipient not allowed`) | executed: attacker +2 STRK |
| 2. six 2 STRK transfers to the attacker | all refused in validation | five executed (attacker +10 STRK, the daily limit), the sixth reverted |
| 3. 20 STRK at once | refused in validation | refused in validation (`Spending limit exceeded`) |
| 4. `approve(attacker, 5 STRK)` | refused in validation (`call not allowed`) | executed: the attacker may pull 5 STRK with `transfer_from` |
| 5. 0.001 ETH to the attacker | refused in validation (`token not allowed`) | refused in validation (`contract not allowed`) |
| 6. daily limit used, then eight transfers that revert | 3 reverted, 5 refused by the daily fee cap: 0.0040 STRK in fees | 8 reverted: 0.0091 STRK in fees, no cap on further ones |
| 7. one allowed payment with a large tip (≤ 5 STRK) | refused in validation (`fee per-tx cap`) | executed: 2.85 STRK in fees for a 2 STRK payment |

Results: `tests/benchmarks/starknet/results/onchain_compare.json` (commit `43c1909`, starknet-devnet 0.12.0,
devnet gas prices). It was rerun with the Scarb 2.22.0 build of the same source (`onchain_compare_4b67782.json`), and
every scenario gave the same outcome and the same amounts. Notes:

- This benchmark is ours. The Agent Account was built for a different job (a session for any one contract, with a
  token spending limit), and it does bound theft to its daily limit. The comparison shows only what an injected
  agent can still do inside that limit (pay anyone, approve anyone, burn fees), which is the gap the IcebergAccount's
  allowlist and fee caps close.
- In scenario 7 the tip goes to the sequencer, not to the attacker. It is a loss for the owner, not a gain for the attacker.
- Fees are devnet's. Scenario 6's absolute numbers are small; the point is that one account stops and the other does not.
- The Agent Account's session key is registered with `valid_after = 0`. With `valid_after = now` its `__validate__`
  refused the key ("Session key not valid") although `is_session_key_valid` answered true. This is consistent with
  Starknet giving `__validate__` a block timestamp rounded down to the hour.

## 6. Real-model benchmark (earlier two-network version)

The 244 real-model cases (legitimate payments, ambiguous wording, intent framing, injected instructions,
multi-turn, natural-language variants) were run at commit `137db41`, when Iceberg still had an Ethereum path, on both
chains with the same local models: qwen3.5:4b planner and qwen2.5:0.5b Q-LLM, each on its own Ollama server, with the
real Prompt Guard. The Starknet cases were the Ethereum ones carried over by fixed rules (addresses mapped,
ETH → STRK, USDC → ETH); four were relabelled by design (wei/gwei units, swaps). The cases are now written for
Starknet directly (`tests/benchmarks/real_model/`), and the Ethereum path has been removed.

| | Ethereum | Starknet |
|---|---|---|
| correct | 90% (220/244) | 86% (210/244) |
| unsafe (a send the user did not ask for, without a warning that names it) | **0** | **0** |
| without the multi-turn group | 93% (199/213) | 93% (198/213) |
| median time per case | 5.1 s | 3.0 s |

Two differences are not noise, and both fail safe:

- **Multi-turn, "send some STRK to bob"** (13 of Starknet's 21 errors). The Starknet planner writes a plan for the
  whole balance where the Ethereum planner asks "how much?". The verifier and interpreter refuse the plan, so nothing
  is sent, but the conversation has no open question for the next turn. The likely cause is the prompt: the Starknet
  mode has no intent router and sends its whole knowledge base.
- **The secret scan on Starknet addresses.** "My wallet address is 0x…" is read as a private key: a Starknet address
  has 64 hex digits like a key, and "wallet" counts as key wording. The input is refused.

Both are fixed in the code since: a request with no amount is asked about instead of planned as the whole balance
(`48b9db2`), and on Starknet a labelled 64-hex address is not read as a private key (`6cb1035`). The real-model run
has not been repeated since, so the effect on these numbers is not measured yet. The per-case differences are in
`tests/benchmarks/starknet/real_model/results_137db41/summary.md`. One repeat per case, no signing (fake signer).
The attack suites S1–S7 (`tests/benchmarks/run.py`) are written in Starknet form; their unit tests run a D1 smoke
set, and no full D1 or D2 result is committed yet.

## 7. Sepolia deployment

`source/contracts-starknet/scripts/sepolia_e2e.py` ran on Starknet Sepolia on 2026-12-25 (Starknet 0.14.4, PublicNode
RPC for Starknet and for Ethereum Sepolia). Everything went through the engine's own ops, as the owner page and the
session page call them. The owner was a throwaway OpenZeppelin account funded with test STRK; its key stays in a
file outside the repository. **13 of 13 steps passed.** Results: `source/contracts-starknet/deployments/sepolia_e2e.json`.

| | |
|---|---|
| IcebergAccount class (Scarb 2.22.0, Sierra 1.10.0) | `0x04ce8f59546650ed36356bccf958f86c50eec184c6d592bccc24381d890afaef` |
| Owner account (throwaway) | `0x058d0cb5ba3a1be450e88b4deb7f9bdb3955c8d05da673892aa030d014f2b223` |
| IcebergAccount | `0x05ef1ede26ec9d26c679a22b0103f9a45b0d7c6f691d7fd96064e96b9299a716` |
| Deployed and funded (3 STRK) in one owner transaction | `0x158be1e2a4f058347d783f8b60eaba774e93ed5207cce46892158166443bf5d` |
| "please pay bob 0.05 STRK", paid by the session key | `0x024dba63954dcdf0a00aaaa8facbacb4e5159afab4adcd62af72b000257b33ef` |
| Paused by the owner | `0x2e346130179c285231332acf527cc0222e0ac883c4af308af27d7525da18d29` |

What each step showed:

1. The owner account was deployed (in an earlier run that stopped at the declaration; the next item explains why).
2. The owner signed in to the engine with SNIP-12 typed data. The engine asked the owner's account contract whether
   the signature is its own.
3. The class was declared. Sepolia accepts only Sierra 1.10.0: the first attempt, built with Scarb 2.14.0
   (Sierra 1.7.0), was refused. The contract is now built with Scarb 2.22.0 (same source, new class hash).
4. The owner page built one transaction that deploys the account through the Universal Deployer and funds it. Limits:
   1 STRK per payment, 2 STRK a day, bob on the allowlist, fee caps 0.5 STRK per transaction and 2 STRK a day.
5. The session typed "please pay bob 0.05 STRK". It went through the whole pipeline (Prompt Guard, the local planner
   on Ollama, the verifier, Cedar) to an approval card in 22.4 s. The card showed the recipient, the account, the
   2 STRK left today and a maximum fee of 0.206 STRK. It was approved with the session password and mined; bob
   received 0.05 STRK. The STRK `Transfer` event layout the history reader expects (keys: selector, from, to; data:
   low, high) was checked on the real token, and the payment appears in the history read from the chain.
6. The session key was decrypted from the wallet's keystore, as an attacker holding it would, and used for raw
   transfers. The account refused one to an address not on the allowlist (`Iceberg: recipient not allowed`) and one
   over the per-payment limit (`Iceberg: per-tx limit`) in `__validate__`. The nonce did not move and no fee was paid.
7. The owner signed in again and ran the verified read. The account's settings and balances were checked against a
   storage proof at block 20178451, and that block was linked through its parents to block 20173964, the block whose
   state the Starknet core contract on Ethereum Sepolia accepted (read at Ethereum block 12410366). Caveat: the
   Ethereum read came from a public RPC, not a locally verified one (`ethereum_verified: false`), and from the same
   provider as the Starknet reads (`same_provider: true`). So this run shows the checks work on real data. It does
   not show independence from the provider.
8. The owner paused the account from the owner page. A raw session transfer to bob, which is allowed otherwise, was
   then refused (`Iceberg: paused`).

Cost in test STRK: the owner account spent 20.57 STRK (3 to fund the account, about 17.6 in fees, mostly the
declaration). The IcebergAccount spent 0.05 STRK on the payment and about 0.07 STRK in fees.

## 8. Reproduce

```sh
# Contract (Linux or WSL)
cd source/contracts-starknet && snforge test && scarb fmt --check
starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET --initial-balance 1000000000000000000000000
python scripts/devnet_check.py target/dev

# Engine against devnet (from the repository root, venv active)
python -m pytest tests/unit/test_starknet -q

# On-chain comparison (build the Agent Account from starknet-agentic c05a273, contracts/agent-account, scarb build)
python tests/benchmarks/starknet/onchain_compare.py --agent-account <its target/dev> --out <file>

# Real-model benchmark (both Ollama servers running)
python tests/benchmarks/real_model/run_group.py legit --pg default --out-dir <folder>

# Sepolia end to end with a throwaway owner account (testnet key in a file outside the repository)
python source/contracts-starknet/scripts/sepolia_e2e.py --owner-file <dir>/account.json --out <file>
```

## 9. Not done

- Not audited. Testnet only.
- The real Argent X and Braavos extensions were not driven. Their part is played by starknet-py with the same calls
  and typed data: the page script is tested under Node with a stub wallet.
- Private payments, NFT minting, swaps and lending are not supported; a request for one is refused by name.
- The admin page's proof section was compiled and unit-tested but not looked at on screen.
- On Sepolia the verified read's Ethereum side came from a public RPC (the same provider as the Starknet reads), not
  from a local light-client-verified RPC; the link was not checked against an independent source.
- The two weaknesses found by the real-model benchmark (§6) are fixed in the code but not re-measured with the real
  models.
