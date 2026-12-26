# Iceberg

A local AI agent for a smart-contract wallet on Starknet, built to resist prompt injection. It turns a request typed
in plain language ("send 0.1 STRK to bob") into a payment from the user's IcebergAccount, a Cairo account contract,
using two models that run on the user's own machine. Starknet design, results and limits:
[`docs/starknet.md`](docs/starknet.md); the technical paper: [`docs/whitepaper.md`](docs/whitepaper.md).

- **Access layer.** Only the owner's own typed text can supply a recipient or an amount. Emails (read-only Gmail), PDFs
  (sandboxed extraction) and pasted text are quarantined, labelled with their source and checked at every step. A
  proposal must pass deterministic checks, Cedar spending rules (every rule change is checked with an SMT solver) and a
  human approval card before anything is signed.
- **IcebergAccount.** A Cairo account contract for the agent's wallet. The session key Iceberg holds may only send
  allowed tokens (STRK, ETH) to allowlisted recipients within per-payment and daily limits, with a capped fee; the fee
  cap is charged during validation, so transactions that revert cannot burn the account either. Loosening a rule waits
  behind a delay, and a guardian can freeze ([`source/contracts-starknet/README.md`](source/contracts-starknet/README.md)).
- **Owner and session keys.** The owner key stays in the owner's own Starknet wallet (Argent X, Braavos) and never enters
  Iceberg; the owner signs on a page the engine serves on `127.0.0.1`. The session key is encrypted on disk and its
  password is typed for every payment.
- **Verified reads.** The owner can check the account's settings and balances with storage proofs, linked through block
  hashes to the block whose state Ethereum L1 accepted, instead of trusting the RPC provider.
- **Local models only.** The planner and the quarantined extractor run in the user's own Ollama on `127.0.0.1`. Nothing
  is hosted for anyone else, and no prompt is sent to a cloud service.

> Runs on Starknet Sepolia and starknet-devnet only. Not audited. All keys, contacts, emails and documents in this
> repository are test accounts or synthetic data.

## 1. Repository layout

| Path | Contents |
|---|---|
| `README.md` | This file: setup, dependencies, resource usage, how to run |
| `diagram/source/` | Architecture diagram source (draw.io) and its build script |
| `source/` | The complete code: the app, the Cairo contract, build tooling ([§3](#3-code-layout)) |
| `tests/` | Runnable tests and benchmarks ([`tests/README.md`](tests/README.md)) |
| `docs/starknet.md` | Iceberg on Starknet: keys and roles, one payment end to end, verified reads, benchmarks, Sepolia run |
| `docs/whitepaper.md` | Technical paper: problem, threat model, design, evaluation, limitations |
| `docs/components.md` | Existing vs built components, what each one can see, who can sign what |
| `docs/failure_analysis.md` | Failure analysis of the earlier multi-network build (historical): failures, causes, defence comparison |

## 2. How it works

```
START → sanitize → injection_guard → pllm_plan → verify_plan → interpret → approve → sign & send
                                                                    └──→ clarify / refuse
```

- **Two models with different privileges** (dual-LLM / CaMeL pattern). The planner (P-LLM, qwen3.5:4b) sees only the
  owner's typed text and writes a JSON plan. The quarantined extractor (Q-LLM, qwen2.5:0.5b, its own Ollama server) reads
  one untrusted segment at a time and returns one typed value. It has no tools.
- **Provenance labels.** Every value carries the labels of everything it came from. A payment's recipient and amount
  accept only values from the user's text, the address book or the system.
- **Deterministic checks decide.** `verify()` checks that each amount and recipient is quoted from an allowed source. The
  Stage-6 validators and Cedar rules then refuse or flag. No check calls a model, and every error fails closed.
- **Human approval, then the chain.** The card shows the decoded call (token, recipient, amount, the remaining on-chain
  limit, the maximum fee) and every flag. The owner ticks the flags and types the session-key password. The signer reads
  the account's limits and allowlist from the chain, refuses what the account would refuse, and compares the signed call
  with the card before broadcasting. The IcebergAccount checks everything again in `__validate__` and `__execute__`.

The desktop app is two processes joined by pipes. The UI (`iceberg`, Rust + iced) displays and takes input. The engine
(`iceberg-engine`, Rust embedding CPython) does all security-relevant work in-process and starts the two Ollama servers
(`127.0.0.1:11434` and `11435`) when nothing answers there.
Details and the diagram source: [`diagram/source/`](diagram/source/), [`docs/components.md`](docs/components.md).

## 3. Code layout

```
source/
├── .cargo/                    Cargo build settings
├── contracts-starknet/        Scarb + Starknet Foundry: IcebergAccount (Cairo), tests, devnet check, Sepolia script
├── deps/                      pinned downloads for the installer (manifest.toml, sha256 each)
├── fixtures/                  synthetic emails, contacts, attack corpora, PDFs, datasets
├── packaging/                 installer build scripts
├── src/
│   ├── access_layer/          stages 0–3 ingress, stage 4 intent, clarification, DAG, stage 6 validators, stage 7 handoff
│   ├── agent/                 LangGraph pipeline, conversation state, run log
│   ├── approval/              approval card
│   ├── bridge/                CedarConnector: provenance label checks, then calls into signing/
│   ├── core/                  addresses, amounts, provenance labels, segments, amount tokenizer, the chain (Starknet Sepolia)
│   ├── document_ingress/      sandboxed PDF extraction
│   ├── executor/              plan interpreter, tools, label checks
│   ├── iceberg_engine/        engine operations: runs, conversation, payments, admin, Gmail, owner bridge
│   ├── iceberg_engine_host/   PyO3 host the UI spawns: binary `iceberg-engine`
│   ├── iceberg_frontend/      native UI (Rust, iced): binary `iceberg`
│   ├── iceberg_sdk/           the same review as a library call
│   ├── integrations/          gmail/ (read-only Gmail), iceberg/ (wallet adapter and gate)
│   ├── llm/                   planner, extractor, Ollama client, redaction
│   ├── policy_wallet/         wallet core: files, keystore, JSON-RPC transport, signer bookkeeping, approval flow
│   ├── security/              sanitisation tiers, injection guard, spotlighting, Prompt Guard, secret scan
│   ├── signing/               Transaction Security Module: Cedar rulebook, SMT check, send ledger
│   ├── starknet_wallet/       IcebergAccount client: session signer, calls, owner page calls, verified reads
│   ├── verify/                verify(): checks plan bindings against the user's text
│   ├── app_paths.py           app and per-user data folder locations
│   └── at_rest.py             encryption of local files at rest (XChaCha20-Poly1305)
├── validation_suite/          access-layer rule suite and the wording benchmark (bench/)
├── xtask/                     installer build (cargo xtask)
└── Cargo.lock, Cargo.toml, Makefile, pyproject.toml, requirements*.txt / *.lock, rust-toolchain.toml, uv.lock
```

## 4. Where to look

| To understand | Read |
|---|---|
| The architecture and information flows | [`diagram/source/README.md`](diagram/source/README.md) (build the PDF from the draw.io source) |
| Iceberg on Starknet: roles, payments, verified reads, benchmarks, the Sepolia run | [`docs/starknet.md`](docs/starknet.md) |
| The Starknet account contract | [`source/contracts-starknet/README.md`](source/contracts-starknet/README.md) |
| Existing vs built components, who sees what, who signs what | [`docs/components.md`](docs/components.md) |
| Failures of the earlier build, their causes, the comparison of fixes (historical) | [`docs/failure_analysis.md`](docs/failure_analysis.md) |
| How the tests are organised | [`tests/README.md`](tests/README.md), [`tests/benchmarks/README.md`](tests/benchmarks/README.md) |
| The Stage-6 checks on every proposal | [`source/src/access_layer/stage6_validation/checks/CHECKS.md`](source/src/access_layer/stage6_validation/checks/CHECKS.md) |
| The access-layer rule suite and wording benchmark | [`source/validation_suite/README.md`](source/validation_suite/README.md) |
| The installer build | [`source/packaging/README.md`](source/packaging/README.md) |

## 5. Setup

### 5.1 Prebuilt releases

This repository has no release yet: build from source (5.3) or build the installer (5.5).

### 5.2 Dependencies (building from source)

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.12 (the engine host embeds it) | everything |
| Rust | 1.99.1, pinned in `source/rust-toolchain.toml`; on Windows the MSVC C++ Build Tools | the app |
| Ollama | tested 0.40.x | the two local models |
| Cedar CLI (`--features analyze`) + cvc5 | 4.14.1 + 1.3.1 | SMT check of every rule change (`source/src/signing/smt.py`); payments are checked by `cedarpy`, installed by `pip` |
| Scarb, Starknet Foundry, starknet-devnet | 2.22.0, 0.65.0, 0.12.0 (Linux or WSL) | the Cairo contract's tests, the devnet check and the engine's devnet tests |
| Node.js | 22.18+ | one test: the owner page's script under a stub wallet |

Python packages are pinned in `source/requirements.lock` and `source/uv.lock`.

### 5.3 Build and run

From `source/` (Windows PowerShell; Linux equivalents in the comments):

```powershell
cd source
# 1. Python venv in source/ (the engine host looks for <checkout>/.venv)
py -3.12 -m venv .venv                       # Linux: python3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1                 # Linux: source .venv/bin/activate
pip install -r requirements-dev.txt          # runtime + test packages

# 2. Models: planner and quarantined extractor on separate local Ollama servers
ollama pull qwen3.5:4b                       # P-LLM, 127.0.0.1:11434
ollama pull qwen2.5:0.5b                     # Q-LLM, 127.0.0.1:11435

# 3. Cedar CLI and cvc5 (rule-change SMT check)
cargo install cedar-policy-cli --version 4.14.1 --locked --features analyze
# cvc5 1.3.1: static build for your OS from https://github.com/cvc5/cvc5/releases/tag/cvc5-1.3.1
$env:CVC5 = "C:\path\to\cvc5\bin\cvc5.exe"       # Linux: export CVC5=/path/to/cvc5/bin/cvc5

# 4. Build and start the app (both binaries in target/debug/)
cargo build -p iceberg-frontend -p iceberg-engine        # Linux: make engine-dev
target\debug\iceberg.exe                                 # Linux: target/debug/iceberg
```

- The app starts `ollama serve` on 11434 and 11435 if nothing answers there; it does not pull models. The tests do not
  start them: run `ollama serve`, and `$env:OLLAMA_HOST="127.0.0.1:11435"; ollama serve` in a second terminal.
  `ICEBERG_PLANNER_HOST` and `ICEBERG_QLLM_HOST` (with or without `http://`) point the engine at other ports of your own
  Ollama. The engine starts servers only on `127.0.0.1` / `localhost`; a host set to another machine would receive the
  prompts, so keep them local.
- First use: choose a Starknet Sepolia RPC on the login card (presets: local starknet-devnet, PublicNode, ZAN; none is
  used before you choose), sign in with Argent X or Braavos, then create and deploy an IcebergAccount in Admin. The
  class must already be declared on the network (`source/contracts-starknet/README.md`). Then type
  `send 0.01 STRK to bob`, or attach a file from `source/fixtures/dummydata/`.
- Never type real keys or seed phrases: run records store the request text.

### 5.4 What is not in the repository

All of these are gitignored and live in `source/`.

| Path | Made by | Without it |
|---|---|---|
| `.venv/`, `target/` | you, steps 1 and 4 | nothing runs |
| `signer_data/`, `runs/`, `.tokens/` | the app (rules and send ledger, wallet folders, run records, Gmail token) | created on first use |
| `models/Llama-Prompt-Guard-2-86M/` | you: download it from Hugging Face (gated) | extraction from untrusted text is refused; typed requests still work |
| `credentials.json` | **you**: your own Gmail OAuth client (below) | Gmail uses the offline mock mailbox |

**Gmail: `credentials.json` is never provided.** Each user makes their own OAuth client; the team holds no Google
credentials and no one else's token. The same steps are shown in the app under the Gmail line:

1. [console.cloud.google.com](https://console.cloud.google.com): create a project, enable the **Gmail API**.
2. OAuth consent screen: **External**, status **Testing**, scope **`gmail.readonly` only**; add your address as a test user.
3. Credentials → OAuth client ID → type **Desktop app** (a Web client is refused). Download the JSON.
4. In the app, Gmail → **choose file…** and pick it; it is copied to the data folder as `credentials.json`. Keep it private.
5. **connect**, and allow read-only access in the browser. The token never reaches the UI or a run record.

### 5.5 Installer build

From `source/`, with rustup and, on Windows, the Visual Studio 2022 C++ Build Tools + Windows SDK:

```bash
rustup toolchain install
cargo xtask modelpack                  # once: model pack from the local Ollama store
cargo xtask all --target windows-x86_64 --flavour full   # or linux-x86_64
```

The full installer bundles Python 3.12 with every package, Ollama and both models, and cvc5. Every download is checked
against its sha256 in `source/deps/manifest.toml`; details in [`source/packaging/README.md`](source/packaging/README.md).

## 6. Running the tests

From the repository root with the venv active. The test categories, commands and what each suite does not cover are in
[`tests/README.md`](tests/README.md).

```powershell
# Unit and integration tests (models replaced by fakes; offline; the devnet tests skip without starknet-devnet)
python -m pytest tests/unit -q
$env:RUN_OLLAMA = "1"; python -m pytest tests/unit -q   # adds the live-model tests (both Ollama servers running)

# Access-layer rule suite
cd source/validation_suite; python -m pytest -q; python run_suite.py --out <folder>; cd ../..

# Benchmarks: suites S1–S7 (malicious content, user wording, hijacked planner, poisoned files, multi-turn, secrets,
# adaptive attacker) at depth D1 (scripted models) or D2 (the real local models)
python tests/benchmarks/run.py --suite all --depth D1 --config all --out-dir <folder>

# Starknet contract (Linux or WSL; scripts/devnet_check.py needs a running starknet-devnet)
cd source/contracts-starknet; snforge test; cd ../..
# Engine tests against starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET; the signer and graph tests also need
# the contract's scarb build output (it has the test token)
$env:ICEBERG_STARKNET_ARTIFACTS = "<checkout>\source\contracts-starknet\target\dev"
python -m pytest tests/unit/test_starknet -q
# A stolen session key on-chain: the IcebergAccount against the starknet-agentic Agent Account (docs/starknet.md §5)
python tests/benchmarks/starknet/onchain_compare.py --agent-account <Agent Account target/dev> --out <file>
```

`--out-dir` writes a run next to the committed one so the two can be compared; `--limit N` is refused without it.

## 7. Resource usage

Measured on the development PC (Windows 11, 6 GB GTX 1660 Ti):

| Item | Value |
|---|---|
| P-LLM qwen3.5:4b / Q-LLM qwen2.5:0.5b | 3.3 GB / 397 MB on disk |
| Python venv | 1.5 GB |
| `iceberg.exe` / `iceberg-engine.exe` (release) | 24.4 MB / 0.3 MB |
| Planner context window | 16,384 tokens: it stays fully on a 6 GB GPU. At 32,768 about 20 % spilled to the CPU and generation dropped from 59 to 38 tok/s |
| Latency of a typed request | median 3.0 s per case in the real-model benchmark on Starknet; 22.4 s from "please pay bob 0.05 STRK" to the approval card in the Sepolia run (cold model, Sepolia reads included) |
| Password check (scrypt N=2^17) | about 0.5 s |
| Fees on Starknet Sepolia (2026-12-25) | the IcebergAccount paid about 0.07 STRK in fees in the end-to-end run; the owner's deployment, mostly the class declaration, about 17.6 STRK |

## 8. Licences

The Rust workspace declares MIT for the UI and engine host crates. `source/contracts-starknet/` is MIT and keeps the
notice of the starknet-agentic Agent Account it started from (`source/contracts-starknet/NOTICE`).
Third-party models and datasets keep their own licences (Llama Prompt Guard 2: Llama 4 Community License).
