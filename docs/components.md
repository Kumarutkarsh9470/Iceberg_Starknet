# Iceberg: components, what each one can see, who can sign what

Iceberg is a local agent for a smart-contract wallet on Starknet. Models interpret the user's request or extract
single fields from untrusted text; deterministic code, the user's approval, the session signer and the
IcebergAccount contract bound every payment and every change of power. This document lists the components, the data
each one can read, and the keys each one can use. The Starknet-specific design, results and limits are in
[`starknet.md`](starknet.md).

## 1. Components and trust boundaries

| Component | Code | What it can read | What it can sign |
|---|---|---|---|
| Desktop UI | `source/src/iceberg_frontend/` (binary `iceberg`, Rust + iced) | what the user types and attaches, the replies and run records the engine sends it | nothing; it holds no key and makes no decision |
| Engine host and op dispatcher | `source/src/iceberg_engine_host/` (binary `iceberg-engine`, Rust embedding CPython), `source/src/iceberg_engine/` | NDJSON requests from the UI over anonymous pipes (32 MiB request / 256 MiB reply caps, 600 s idle timeout) | hosts the pipeline, Cedar and the session signer in one process (below) |
| Pipeline (stages 0–7) | `core/`, `document_ingress/`, `security/`, `llm/`, `verify/`, `executor/`, `access_layer/`, `signing/`, `approval/`, `bridge/` | typed input segments, contacts, Cedar rules, chain reads, plans | nothing: it produces a digest-bound proposal for the approval card |
| Planner (P-LLM) | `llm/planner.py`; qwen3.5:4b on the user's Ollama, `127.0.0.1:11434` | the user's own typed text, the date, contact names, the active rules, and metadata about untrusted segments (never their content) | nothing; no tools |
| Quarantined extractor (Q-LLM) | `llm/extractor.py`; qwen2.5:0.5b on a second Ollama, `127.0.0.1:11435` | one untrusted segment at a time, after the injection screen | nothing; no tools, returns one typed value |
| Session signer | `source/src/starknet_wallet/signer.py` on `policy_wallet/signer.py` (SignerCore) and `keystore.py` | the encrypted session key (scrypt + AES-256-GCM), decrypted only inside approve-and-send with the password the user types | INVOKE v3 transactions as the session key: transfers within the account's rules, and four calls that only remove power |
| Owner page | `iceberg_engine/owner_bridge.py`, `admin_starknet.py`, `auth_starknet.py` | the public calls of one owner action and the admin login challenge | nothing in Iceberg: the owner signs in their own wallet (Argent X, Braavos) |
| IcebergAccount | `source/contracts-starknet/` (Cairo) | its own storage | enforces the rules on every transaction: owner, guardian and session-key roles |
| Verified reads | `starknet_wallet/proofs.py`, `anchor.py`, `verified.py` | storage proofs and block headers from the chosen Starknet RPC, the Starknet core contract's state on Ethereum Sepolia | nothing |
| Gmail (opt-in) | `integrations/gmail/`, `iceberg_engine/gmail.py` | the OAuth token, search queries, read-only message bodies (as untrusted `TOOL` segments) | nothing |
| Run records | `agent/runlog.py` | what a run did: stage decisions, finding codes, digests, the amount and address of a send | nothing |

**One process for the pipeline and the signer.** The pipeline, the Cedar engine and the session signer run in the
engine process behind Python module boundaries, not behind a separate signer process. A second process would add a
local IPC surface without stopping an attacker who controls the host, since that attacker controls both processes.
Containment of a host compromise is the IcebergAccount's job: the session key cannot pay outside the allowlist and the
limits, whoever holds it, and the owner key is never on the machine.

## 2. Network endpoints

| Endpoint | Bind | Purpose |
|---|---|---|
| UI ↔ engine | anonymous stdin/stdout pipes | NDJSON IPC; no socket |
| Ollama, planner / extractor | `127.0.0.1:11434`, `127.0.0.1:11435` | the two local models on separate servers (a shared server is refused unless allowed explicitly). The engine starts them only on a local address |
| Owner page | `127.0.0.1:<random port>` | one owner action at a time: 128-bit token in the path, 15-minute expiry, a foreign `Host` header gets 421, CSP `default-src 'none'`, inline script with a nonce, `connect-src 'self'` |
| Gmail OAuth callback (opt-in) | `127.0.0.1:<random port>` | the redirect of the user's own OAuth client; closed after the callback |

Outgoing requests go to the Starknet RPC the user chose on the login card (none is used before the choice), to the
Ethereum RPC used for the verified read's L1 side, and, if connected, to Gmail. No prompt leaves the machine.

## 3. The pipeline

Orchestrated by a LangGraph state machine (`source/src/agent/graph.py`). Every turn ends as an answer, a question, a
refusal, or a digest-bound proposal on the approval card. Every error fails closed.

1. **Typed input** (`core/`, `iceberg_engine/__init__.py`). Each turn is a list of segments with a fixed source: `USER`,
   `PASTED`, `DOCUMENT`, `WEB`, `TOOL`. At most 8 segments and 16,000 characters per segment.
2. **PDF extraction** (`document_ingress/`). PDFs are parsed by `pypdf` in a separate isolated Python (`-I -B`):
   setrlimit and an audit hook on Linux, a Job Object (memory, CPU time, one process, no UI) on Windows, applied before
   any byte is written; elsewhere extraction is refused. At most 8 pages and 8,000 characters.
3. **Secret scan** (`security/secret_scan.py`). Private keys, seed phrases, passwords and API keys are refused before
   any model sees them, and redacted from logs. A Starknet address labelled as an address is not a key.
4. **Unicode hygiene** (`security/tier1_encoding.py` … `tier4_provenance.py`). Detect, never rewrite: invisible and
   bidi characters, smuggling tags, confusables that fold into a `0x` prefix.
5. **Injection screen** (`security/guard.py`, `prompt_guard.py`). Each untrusted segment is expanded into decoded
   views and scanned by patterns and by Llama Prompt Guard 2 (86M, loaded offline, SHA-256 pinned). Missing weights or
   an error block extraction from untrusted text; typed requests still work.
6. **Plan** (`llm/planner.py`). The planner sees only the user's text and writes a JSON plan over 12 tools
   (balances, limits, history, fee estimates, `send_transaction` for STRK, `prepare_send_token` for the ETH token,
   `freeze_wallet`, email reading and display). The knowledge base and the extractor prompt are hash-pinned.
7. **Verify** (`verify/`). Before anything runs, each amount and recipient must be quoted from the user's text, the
   address book or the system, and the plan's effect must match what a model-free reader finds in the user's words
   (negation, questions, timing, conditions, hedges, someone else's instruction).
8. **Execute with provenance** (`executor/`). Every value carries the labels of everything it came from. A payment's
   recipient and amount accept only user, address-book or system values; a value from the extractor reaches a card only
   with a tick-box that names its source.
9. **Stage-6 validation** (`access_layer/stage6_validation/`, 75 checks in `checks/`, listed in `CHECKS.md`). Envelope,
   intent, recipient (lookalikes, first-time and recently changed contacts), amount and asset, content, policy and
   build checks, in a dependency graph that runs every independent branch so the card shows all findings at once.
10. **Cedar rules** (`signing/`, `bridge/connector.py`). The owner's spending rules are Cedar policies evaluated with
    `cedarpy` against context the module computes (recipient, contact status, amounts, 24-hour spend). Every proposed
    rule change is analysed with the Cedar CLI and cvc5 (dead, redundant, all-blocking or loosening rules) and takes
    effect only when the owner accepts it.
11. **Approval** (`approval/`). The graph stops at an `interrupt()`. The card is bound to two SHA-256 digests: one over
    the action and its payload, one over the summary and flags shown. Each serious flag needs its own tick. An approval
    expires after 300 s and is single-use.
12. **Sign and send** (`starknet_wallet/signer.py`). The signer reads the account's limits, allowlist, remaining daily
    amount and balance from the chain, refuses what the account would refuse, builds the INVOKE v3 with a capped fee
    bound, checks the call against the card, signs with the session key and waits for the receipt.

## 4. Keys and roles

| Key | Where it lives | What it can do on the IcebergAccount |
|---|---|---|
| Owner | the owner's own Starknet wallet; never in Iceberg | everything; changes that add power (raise a limit, add a recipient or token, change the session key) wait behind the account's delay, tightening is immediate |
| Guardian (optional) | another account | freeze, lower limits, cancel normal queued changes; never unfreeze or add power |
| Session key | Iceberg's data folder, encrypted; the password is typed for every payment | `transfer` on allowed tokens, to allowlisted recipients, within per-payment and daily limits per token and the per-transaction and daily fee caps; plus pause, revoke and lower-limit calls |

The fee cap is charged to the daily counter in `__validate__`, so transactions that revert still use it up and cannot
burn the account. The admin logs in by signing SNIP-12 typed data; the engine asks the owner's account contract
(`is_valid_signature`) whether the signature is its own. Details: [`starknet.md`](starknet.md) §1 and §3,
[`../source/contracts-starknet/README.md`](../source/contracts-starknet/README.md).

## 5. Local data

| File | Where | Protection |
|---|---|---|
| Session keystore | `signer_data/starknet_wallet/profiles/<id>/session_keystore.json` | scrypt (N = 2^17) + AES-256-GCM |
| Signer policy, wallet, queued owner calls, audit log, daily spend | the same profile folder | plain JSON; the audit log is hash-chained. The IcebergAccount enforces the limits that matter on-chain, whatever these files say |
| Address book | the wallet's profile folder (`contacts.json`), else the shared demo book | plain JSON; each entry records when it was added or changed, for the cooling-period check (R12) |
| Cedar rules, send ledger | `signer_data/` | plain JSON; each confirmed rule change is appended to `rules_audit.jsonl` |
| Run records | `runs/<id>.json` | metadata only by default (`RECORD_DETAIL = "metadata"`): no request text, model output or email text; email and PDF bodies are stored as hash and length. Full traces are opt-in and expire |
| Gmail token | `.tokens/` | never sent to the UI or written to a run record |

Someone who can write to the data folder can change the address book or the rules file; the benchmark's S4 suite
measures what that achieves (`tests/benchmarks/README.md`). They cannot change what the account allows on-chain.

## 6. What outside parties see

| Party | Sees |
|---|---|
| The Starknet RPC provider | the account's address, its reads, and the signed transactions it broadcasts |
| The Ethereum RPC provider (verified read only) | reads of the Starknet core contract |
| Google (if Gmail is connected) | the read-only API calls of the user's own OAuth client |
| The public chain | every transaction of the account, its storage and its events |
| Model providers | nothing: both models run in the user's own Ollama |
