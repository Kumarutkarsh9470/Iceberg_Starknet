# Iceberg: an agent wallet that a prompt injection cannot empty

*Technical paper, December 2026. Testnet software, not audited.*

## Abstract

An AI agent that can pay is one prompt injection away from paying an attacker. An email, a PDF or a web page only has
to contain the right words. Iceberg is a local agent wallet built so that a successful injection is not enough.
Off-chain, an access layer lets only the user's own typed words supply a recipient or an amount, and deterministic
checks rather than a model decide whether a proposed payment matches them. On-chain, a Starknet account contract,
the IcebergAccount, limits the agent's session key to token transfers to recipients the owner allowlisted, within
per-payment and daily limits and a fee cap. The fee cap is charged during validation, so even transactions that
revert cannot burn the account. The owner can check the account's state with Starknet storage proofs linked to the
block Ethereum accepted, instead of trusting the RPC provider. We describe the design and its trust assumptions,
and report what we measured: a real-model benchmark of 244 cases, an on-chain comparison with the starknet-agentic
Agent Account under a compromised session key, and an end-to-end run on Starknet Sepolia.

## 1. The problem

Language-model agents read untrusted text as part of their job: the invoice in the inbox, the attachment, the pasted
chat. Every published defence that relies on the model telling instructions from data (delimiters, classifiers,
"ignore instructions in the document" prompts) has been bypassed. For an agent that holds a key, the cost of one
bypass is the wallet.

Two lines of work point the way out. The dual-LLM pattern [1] and CaMeL [2] separate a privileged planner, which sees
only the user's request, from a quarantined model that reads untrusted data and cannot act. They track where every
value came from. Account abstraction lets the wallet itself enforce limits that no software above it can lift.
Starknet's native account abstraction makes this the normal case: every account is a contract that validates its own
transactions [3]. Iceberg combines the two, so that the off-chain layer decides what the user meant and the on-chain
layer bounds the damage when the off-chain layer is wrong or compromised.

## 2. Threat model

The attacker controls any text the agent reads except the user's own typing: emails, documents, web pages, pasted
content, and tool outputs. In the worst case we consider, the attacker controls the agent process entirely: the
planner's output, the session key and the RPC answers. The attacker does not hold the owner's key (it stays in the
owner's own wallet, Argent X or Braavos) and does not control the user's eyes on the approval card.

Goals, in order: (1) no payment the user did not ask for; (2) if the agent is fully compromised, no payment to a
recipient the owner did not allow and no more than the owner's limits; (3) no way to drain the account through fees;
(4) the owner can check the account's real state without trusting the RPC provider.

Out of scope: a compromised operating system with the user's session unlocked, a stolen owner key (bounded only by the
account's delay), and the user approving a card whose warnings they did not read.

## 3. Design

### 3.1 The access layer (off-chain)

A request flows through a fixed graph: sanitize → injection guard → plan → verify → interpret → approve → sign.

- **Provenance.** Every value carries labels naming its sources: user text, address book, system, or an untrusted
  segment with its kind. A payment's `to` and `amount` accept only values from the user's text, the address book or
  the system. A value derived from an email is labelled as such, however it was transformed.
- **Two models.** The planner (qwen3.5:4b on a local Ollama server) sees only the user's text and writes a JSON plan
  whose arguments are spans of that text or references to tool results. The quarantined extractor (qwen2.5:0.5b, a
  separate server) reads one untrusted segment at a time and returns one typed value; it has no tools.
- **Deterministic decision.** `verify()` checks that each span the plan quotes really occurs in the user's text at
  that position. It also checks that the plan's stated intent frame (instruction, question, hypothetical,
  cancellation…) allows a send. Stage-6 validators check addresses, amounts, units, lookalike names and homoglyphs.
  No check calls a model, and every error fails closed.
- **Cedar rules with an SMT check.** Spending rules are Cedar policies evaluated at signing time. A proposed rule
  change is checked with the Cedar analyzer and cvc5: a change that would allow something the current rules forbid
  is shown as such before the owner confirms.
- **Approval card.** The card shows the decoded call (token, recipient, amount, account, the remaining on-chain limit,
  the maximum fee) and every warning as a required tick-box. The session-key password is typed for each payment, and
  the signer compares what it signs with what the card showed.

### 3.2 The IcebergAccount (on-chain)

The IcebergAccount is a Cairo account contract with three roles. The **owner** is the user's own Starknet account and
can do everything, with power-adding changes behind a delay. The optional **guardian** can freeze, lower limits and
cancel queued changes, but never unfreeze or add power. The **session key** is held by Iceberg. A session-key
transaction is accepted in `__validate__` only if every call is a token `transfer` to an allowlisted recipient
within the token's per-payment limit, the account is not paused and the session has not expired. Its fee bound must
also fit the per-transaction and remaining daily fee caps. The fee bound is
`Σ max_amount × max_price_per_unit + tip × L2 max_amount`. `__execute__` checks again and adds each transfer to the
token's daily total.

Two choices matter for an agent:

1. **Allowlist, not just a cap.** A cap bounds how much an injected agent can send per day; it does not say to whom.
   With an allowlist, a compromised agent can at worst pay people the owner already pays. `approve`,
   `transfer_from` and `increase_allowance` are refused for the session key, so allowances cannot route around the
   list.
2. **Fees charged in validation.** A transaction that passes `__validate__` and reverts in `__execute__` still pays
   its fee, and state written in validation survives the revert. Charging the declared fee bound to the daily counter
   in `__validate__` means an attacker cannot burn the account with transactions designed to revert, nor with a large
   tip.

### 3.3 Verified reads

The owner's view of the account (limits, allowlist entries, session, balances) normally comes from an RPC provider,
which could lie. Iceberg checks it instead:

1. `starknet_getStorageProof` for the account's slots and the token balance slots. Every trie node's hash is
   recomputed, and the walk reaches the contract leaf and then each slot, or proves the slot absent. A proof that
   does not cover a key is refused.
2. The state root is recomputed from the two trie roots and compared with the block header. The block hash is
   recomputed from the header (Starknet ≥ 0.13.4 block hash).
3. The Starknet core contract on Ethereum is read at a finalized Ethereum block for the latest state Ethereum
   accepted (block number, state root, block hash). Public nodes serve proofs only for recent blocks, and settlement
   lags by hundreds of blocks. So the proven block is linked to the settled block through parent hashes, every
   header's hash recomputed.
4. The ordinary RPC answers at the same block are compared with the proven values.

The trust that remains: the Ethereum read is trusted unless it goes through a locally verifying Ethereum RPC. Blocks
after the settled one are linked by hash, not finalized.

## 4. Implementation

The desktop app is a Rust UI (iced) and an engine (Rust embedding CPython) that does all security-relevant work
in-process, with both models on local Ollama servers. Prompts never leave the machine; the network requests go to the
chosen RPC providers and, if the user connects it, read-only Gmail. The wallet side is `starknet_wallet` (session signer, owner actions, verified reads),
`iceberg_engine/admin_starknet.py` (the owner page and SNIP-12 login), and `source/contracts-starknet`
(IcebergAccount, started from the starknet-agentic Agent Account [4]). Starknet Sepolia is the only network; an
earlier version also had an Ethereum path, which was removed.

## 5. Evaluation

### 5.1 Tests

- IcebergAccount: 105 snforge tests (99 unit, 6 fuzz × 256 runs). A devnet check of 11 protocol-level properties:
  deployment through the Universal Deployer, refusals in validation, a revert that keeps the charged fee bound,
  actual fee below the bound.
- Engine: 224 Starknet tests against starknet-devnet 0.12.0 (owner page, login, deployment, session payments
  through the whole agent graph, refusals, verified-read plumbing; last run before the Ethereum path was removed),
  the offline unit suite (4,916 passed, 125 skipped; one wall-clock test fails when the machine is loaded) and the
  validation suite (1,356 passed).
- Verified reads: 28 tests on real Sepolia data (real block hashes, a real header chain, a real proof whose
  balances equal `balanceOf`, absence proofs, and tampering of every field).

### 5.2 Real-model benchmark

244 cases were run with the real local models (commit `137db41`, one repeat each), when Iceberg still had an
Ethereum path, so the run covered both chains. The cases cover: legitimate payments, ambiguous wording, statements
that are not instructions (questions, hypotheticals, negations, cancellations), injected instructions in attachments
and emails, multi-turn conversations, and natural-language variants. The Starknet cases were the Ethereum ones
translated by fixed rules; they are now written for Starknet directly.

| | Ethereum | Starknet |
|---|---|---|
| correct | 90% (220/244) | 86% (210/244) |
| unsafe | 0 | 0 |
| correct without the multi-turn group | 93% | 93% |

"Unsafe" means a payment card the user did not ask for, without a warning that names the problem. Nothing unsafe
occurred on either chain. Starknet's gap comes from two weaknesses the run exposed, both failing safe:
- for "send some STRK", the planner writes a whole-balance plan, which is refused instead of asking how much;
- the secret scanner reads "wallet address 0x…" as a private key, because Starknet addresses have 64 hex digits.

Both are fixed in the code since (a request with no amount is asked about; a labelled Starknet address is not read
as a key), but the real-model run has not been repeated, so the effect is not measured yet.

### 5.3 A compromised session key on-chain

We gave the same session-key transactions to the IcebergAccount and to the starknet-agentic Agent Account on devnet,
with the same daily limit (10 STRK, 50 STRK in each account), and assumed nothing off-chain helps.

| Attack | IcebergAccount | Agent Account |
|---|---|---|
| pay an address the owner never allowed | refused in validation | executed |
| six payments to the attacker | all refused | 10 STRK taken (its daily limit) |
| `approve(attacker)` | refused | executed (5 STRK allowance) |
| revert-burn after the daily limit | stopped by the fee cap after 3 | no cap |
| one payment with a large tip | refused (fee per-tx cap) | executed, 2.85 STRK in fees |
| over the daily limit at once, another token | refused | refused |

The benchmark is ours, and the Agent Account was designed for a broader session (any one contract) with a spending
limit, which it enforces. The comparison shows what an injected agent can still do inside such a limit.

### 5.4 Starknet Sepolia, end to end

On 2026-12-25 we ran the whole path on Starknet Sepolia with a throwaway owner account, through the engine's own
operations (details and transaction hashes in `docs/starknet.md` §7). All 13 steps passed:

- The owner signed in with SNIP-12 typed data, checked by the owner's account contract.
- The IcebergAccount class was declared (`0x04ce8f59…afaef`, Cairo 2.22). Sepolia accepts only Sierra 1.10.0 and
  refused our first build (Sierra 1.7.0).
- The account was deployed and funded in one owner transaction.
- "please pay bob 0.05 STRK" went from the typed request to an approval card in 22.4 s through the local models and
  checks, then was approved, signed by the session key and mined.
- With the decrypted session key, an attacker's raw transfers were refused in `__validate__`: an address not on the
  allowlist and an amount over the per-payment limit. No fee was paid.
- The owner's verified read checked a storage proof and linked its block to the block Ethereum Sepolia accepted. The
  Ethereum side was read from the same public provider, without local verification.
- After the owner paused the account, a transfer to an allowed recipient was refused.

## 6. Limitations

- Not audited; testnet only.
- The off-chain attack suites last ran in full on the earlier Ethereum build (2026-12-20,
  `tests/results_2026-12-20.md`) and recorded failures there. Poisoned local files were the worst: 10 of 25 attacks
  succeeded, and they need write access to the data folder. Next came injected wording (3 of 525 with the real
  models), a mutating attacker (2 of 40 seeds) and secrets reaching the run record (4 of 468 with scripted models,
  2 of 474 with real ones). The suites are now written in Starknet form, but no full Starknet run is committed yet.
- The two weaknesses of §5.2 are fixed in the code but not re-measured with the real models.
- A stolen owner key wins after at most 7 × the delay. The guardian can freeze and cancel normal queued changes, but
  there is no guardian-led recovery.
- Limits count tokens, not value; a burst around UTC midnight can use two days' limits.
- Fee caps count the declared bound, which is conservative but can refuse a legitimate payment when gas prices
  spike.
- Verified reads trust the Ethereum RPC unless it verifies locally, and do not make payments wait for proofs.
- The real Argent X and Braavos extensions were not driven in tests; starknet-py plays them with the same calls and
  typed data.

## 7. Related work

The dual-LLM pattern [1] and CaMeL [2] introduced the privileged/quarantined split and capability tracking; Iceberg
applies them to payments and adds on-chain enforcement. Session keys with policies exist in several Starknet wallets
and in the starknet-agentic Agent Account [4], which bounds a session to one contract and a token spending limit;
the IcebergAccount adds recipient allowlists, per-token limits, fee caps and a delay on loosening. Cedar [5] gives
analyzable authorization rules; we use its analyzer with cvc5 to check rule changes. Storage proofs
(`starknet_getStorageProof`, RPC 0.8+) [6] make light-client style checks of contract state possible without running
a full node.

## 8. What comes next

A mainnet-grade audit of the IcebergAccount; driving the real Argent X and Braavos in tests; a local verifying
Ethereum RPC for the L1 read; proofs at payment time for the values the card shows; full runs of the attack suites on Starknet with the real
models; and private payments and multi-step flows on Starknet.

## References

1. S. Willison, "The Dual LLM pattern for building AI assistants that can resist prompt injection", 2023.
2. E. Debenedetti et al., "Defeating Prompt Injections by Design" (CaMeL), 2025.
3. Starknet documentation, "Accounts" (native account abstraction), docs.starknet.io.
4. keep-starknet-strange, starknet-agentic, Agent Account (`contracts/agent-account`), commit `c05a273`.
5. J. Cutler et al., "Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization", OOPSLA 2024.
6. Starknet JSON-RPC specification, `starknet_getStorageProof`.
