# Iceberg

> **Starknet.** With `ICEBERG_CHAIN=starknet-sepolia` the agent pays through the IcebergAccount, a Cairo account
> contract, on Starknet Sepolia. The owner uses their own Argent X or Braavos wallet and can check the account with
> storage proofs. Ethereum Sepolia (PolicyWallet) is still the default and works as before. Starknet design, results
> and limits: [`docs/starknet.md`](docs/starknet.md); the technical paper: [`docs/whitepaper.md`](docs/whitepaper.md).

A local AI agent for a smart-contract wallet, built to resist prompt injection. It turns a request typed in
plain language ("send 0.1 ETH to bob") into a transaction proposal, using two models that run on your own machine.

- **Access layer.** Only the owner's own typed text can supply a recipient or an amount. Emails (read-only Gmail), PDFs
  (sandboxed extraction) and pasted text are quarantined, labelled with their source and checked at every step. A
  proposal must pass deterministic checks, Cedar spending rules (every rule change is checked with an SMT solver) and a
  human approval card before anything is signed.
- **PolicyWallet.** A smart-contract wallet that the agent can pay from only through an encrypted session key, within
  limits the owner set on-chain: per-payment and daily caps, a recipient allowlist, expiry and a freeze switch. The
  password is typed for every payment. The owner key stays in MetaMask (on the phone or in the browser) and never enters
  Iceberg; a phone can hold the wallet's unlock secret and its freeze-only guardian key.
- **IcebergAccount (Starknet).** A Cairo account contract for the agent's wallet: the session key may only send allowed
  tokens to allowlisted recipients within per-payment and daily limits, with a capped fee; loosening a rule waits behind
  a delay, and a guardian can freeze ([`source/contracts-starknet/README.md`](source/contracts-starknet/README.md)).
  The fee cap is charged during validation, so transactions that revert cannot burn the account either.
- **Verified reads (Starknet).** The owner can check the account's settings and balances with storage proofs, linked
  through block hashes to the block whose state Ethereum accepted, instead of trusting the RPC provider.
- **PrivateVault** (Ethereum path). Private payments: the sender deposits a commitment that only the recipient can
  claim, and the recipient withdraws with a zero-knowledge proof that does not reveal which deposit it was.

> Runs on testnets only (Ethereum Sepolia, Starknet Sepolia, local anvil and starknet-devnet). All keys, contacts, emails and documents in this repository are test accounts or synthetic data.

## 1. Repository layout

| Path | Contents |
|---|---|
| `README.md` | This file: setup, dependencies, resource usage, how to run |
| `diagram/source/` | Architecture diagram source (draw.io) and its build script |
| `source/` | The complete code: the app, contracts, wallet pages, build tooling ([§3](#3-code-layout)) |
| `tests/` | Runnable tests and benchmarks, plus `tests/results.md` with every result ([`tests/README.md`](tests/README.md)) |
| `docs/starknet.md` | Iceberg on Starknet: keys and roles, one payment end to end, verified reads, benchmarks, Sepolia run |
| `docs/whitepaper.md` | Technical paper: problem, threat model, design, evaluation, limitations |
| `docs/components.md` | Existing vs built components, what each one can see, who can sign what, end-to-end traces |
| `docs/failure_analysis.md` | Reproduced failures, their causes in the code, defence comparison, alternatives |

`docs/components.md` and `docs/failure_analysis.md` still describe the Ethereum build, including parts this repository
no longer contains (RPC Handler, unlinkable API keys); they are revised with the Starknet path.

## 2. How it works

```
START → sanitize → injection_guard → pllm_plan → verify_plan → interpret → approve → sign & send
                                         └──→ policy_edit (rule proposal)   └──→ clarify / refuse
```

- **Two models with different privileges** (dual-LLM / CaMeL pattern). The planner (P-LLM, qwen3.5:4b) sees only the
  owner's typed text and writes a JSON plan. The quarantined extractor (Q-LLM, qwen2.5:0.5b, its own Ollama server) reads
  one untrusted segment at a time and returns one typed value. It has no tools.
- **Provenance labels.** Every value carries the labels of everything it came from. `send.to` accepts only values from
  the user's text, the address book or the system.
- **Deterministic checks decide.** `verify()` checks that each amount and recipient is quoted from an allowed source. The
  Stage-6 validators and Cedar rules then refuse or flag. No check calls a model, and every error fails closed.
- **Human approval, then the chain.** The card shows the decoded transaction and every flag. The owner ticks the flags and
  types the session-key password. The signer compares the signed bytes with the card before broadcasting. The PolicyWallet
  contract enforces expiry, per-payment and daily limits, a recipient allowlist and a pause switch.

The desktop app is two processes joined by pipes. The UI (`iceberg`, Rust + iced) displays, takes input and starts the
helper processes: the engine and a Tor client (no request uses Tor yet). The engine
(`iceberg-engine`, Rust embedding CPython) does all security-relevant work in-process and starts the two Ollama servers
(`127.0.0.1:11434` and `11435`) when nothing answers there.
Details and the diagram source: [`diagram/source/`](diagram/source/), [`docs/components.md`](docs/components.md).

## 3. Code layout

```
source/
├── .cargo/                    Cargo build settings
├── contracts/                 Foundry: PolicyWallet, PrivateVault, IcebergNFT, tests and invariants (Ethereum)
├── contracts-starknet/        Scarb + Starknet Foundry: IcebergAccount (Cairo), tests, devnet check
├── deps/                      pinned downloads for the installer (manifest.toml, sha256 each)
├── fixtures/                  synthetic emails, contacts, attack corpora, PDFs, datasets
├── packaging/                 installer build scripts, Tor config
├── src/
│   ├── access_layer/          stages 0–3 ingress, stage 4 intent, clarification, DAG, stage 6 validators,
│   │                          stage 7 handoff, swap and Aave lending checks
│   ├── agent/                 LangGraph pipeline, conversation state, run log
│   ├── approval/              approval card
│   ├── bridge/                CedarConnector: provenance label checks, then calls into signing/
│   ├── core/                  Address, Wei, provenance labels, segments, amount tokenizer
│   ├── document_ingress/      sandboxed PDF extraction
│   ├── executor/              plan interpreter, tools, label checks
│   ├── iceberg_engine/        engine operations: runs, conversation, payments, admin, Gmail, phone, owner bridge
│   ├── iceberg_engine_host/   PyO3 host the UI spawns: binary `iceberg-engine`
│   ├── iceberg_frontend/      native UI (Rust, iced): binary `iceberg`; starts the engine and Tor
│   ├── integrations/          gmail/ (read-only Gmail), iceberg/ (wallet adapter and gate)
│   ├── llm/                   planner, extractor, Ollama client, redaction
│   ├── policy_wallet/         PolicyWallet account, session signer, keystore, private notes, phone unlock
│   ├── security/              sanitisation tiers, injection guard, spotlighting, Prompt Guard, secret scan
│   ├── signing/               Transaction Security Module: Cedar rulebook, SMT check, send ledger
│   ├── verify/                verify(): checks plan bindings against the user's text
│   ├── app_paths.py           app and per-user data folder locations
│   └── at_rest.py             encryption of local files at rest (XChaCha20-Poly1305)
├── validation_suite/          access-layer rule suite and the wording benchmark (bench/)
├── wallet/                    Node/TypeScript: owner page, phone page, ZK proving scripts
├── xtask/                     installer build (cargo xtask)
└── Cargo.lock, Cargo.toml, Makefile, pyproject.toml, requirements*.txt / *.lock, rust-toolchain.toml, uv.lock
```

## 4. Where to look

| To understand | Read |
|---|---|
| The architecture and information flows | [`diagram/source/README.md`](diagram/source/README.md) (build the PDF from the draw.io source) |
| Existing vs built components, who sees what, who signs what, end-to-end traces | [`docs/components.md`](docs/components.md) |
| Failures, their causes, the comparison of fixes, remaining weaknesses | [`docs/failure_analysis.md`](docs/failure_analysis.md) |
| How the tests are organised, and every result | [`tests/README.md`](tests/README.md), [`tests/results.md`](tests/results.md) |
| Iceberg on Starknet: roles, payments, verified reads, benchmarks | [`docs/starknet.md`](docs/starknet.md) |
| The Starknet account contract | [`source/contracts-starknet/README.md`](source/contracts-starknet/README.md) |
| The PolicyWallet: session key, limits, private notes, phone unlock | [`source/src/policy_wallet/README.md`](source/src/policy_wallet/README.md) |
| The Stage-6 checks on every proposal | [`source/src/access_layer/stage6_validation/checks/CHECKS.md`](source/src/access_layer/stage6_validation/checks/CHECKS.md) |
| The access-layer rule suite and wording benchmark | [`source/validation_suite/README.md`](source/validation_suite/README.md) |
| The installer build and Tor | [`source/packaging/README.md`](source/packaging/README.md), [`source/packaging/tor/README.md`](source/packaging/tor/README.md) |

## 5. Setup

### 5.1 Prebuilt releases

This repository has no release yet: build from source (5.3) or build the installer (5.5). The full installer needs no build: it bundles Python 3.12 with every package, Ollama and both models, Prompt Guard 2, Tor,
Node, the Cedar CLI and cvc5. GitHub limits a release file to 2 GiB, so each installer is uploaded in parts of 1.9 GB;
download every file of your platform into one folder.

| | Windows x86_64 | Linux x86_64 |
|---|---|---|
| Files | `Iceberg-0.2.0-windows-x86_64-full.exe` + `…-full-1.bin`, `-2.bin`, … | `Iceberg-0.2.0-linux-x86_64-full.tar.xz.001`, `.002`, … |
| Check | compare `Get-FileHash <file>` with `Iceberg-0.2.0-windows-x86_64-full.sha256` | `sha256sum -c Iceberg-0.2.0-linux-x86_64-full.sha256` |
| Install | run the `.exe` (it reads the `.bin` files beside it). The installer is not code-signed: on the SmartScreen prompt choose **More info → Run anyway**. Installs for the current user, no admin | `cat Iceberg-*.tar.xz.0* > iceberg.tar.xz`, `tar -xJf iceberg.tar.xz`, `./Iceberg/install.sh` (copies to `~/.local/share/iceberg-app` and adds a menu entry) |
| Program | `%LOCALAPPDATA%\Programs\Iceberg\bin\iceberg.exe` | `~/.local/share/iceberg-app/bin/iceberg` |
| Data folder | `%LOCALAPPDATA%\Iceberg` | `~/.local/share/iceberg` |

After installing, `iceberg --doctor` checks every installed file against its hash and `iceberg --smoke status '{}'` boots
the engine. The only thing to add yourself is a Gmail `credentials.json` (5.4).

### 5.2 Dependencies (building from source)

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.12 (the engine host embeds it) | everything |
| Rust | 1.99.1, pinned in `source/rust-toolchain.toml`; on Windows the MSVC C++ Build Tools | the app |
| Ollama | tested 0.40.x | the two local models |
| Cedar CLI (`--features analyze`) + cvc5 | 4.14.1 + 1.3.1 | SMT check of every rule change (`source/src/signing/smt.py`); sends are checked by `cedarpy`, installed by `pip` |
| Node.js | 22.18+ | private notes (PrivateVault), signer tests |
| Foundry (`forge`, `anvil`, `cast`) | | Ethereum contract tests, D3 and on-chain suites |
| Scarb, Starknet Foundry, starknet-devnet | 2.14.0, 0.64.0, 0.12.0 (Linux or WSL) | the Cairo contract's tests and devnet check |
| Tor | Expert Bundle | started by the app; no request uses it yet ([`source/packaging/tor/README.md`](source/packaging/tor/README.md)) |

Python packages are pinned in `source/requirements.lock` and `source/uv.lock`.

### 5.3 Build and run

From `source/` (Windows PowerShell; Linux equivalents in the comments):

```powershell
cd source
# 1. Python venv in source/ (the engine host looks for <checkout>/.venv)
py -3.12 -m venv .venv                       # Linux: python3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1                 # Linux: source .venv/bin/activate
pip install -r requirements-dev.txt          # runtime + test packages

# 2. Models: planner and quarantined extractor on separate Ollama servers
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
- First use: type `send 0.01 ETH to bob`, or attach a file from `source/fixtures/dummydata/`. To pay on Sepolia, log in as
  admin with MetaMask, then create and deploy a PolicyWallet in Admin ([`source/src/policy_wallet/README.md`](source/src/policy_wallet/README.md)).
- Starknet: start the app with `ICEBERG_CHAIN=starknet-sepolia` (PowerShell: `$env:ICEBERG_CHAIN = "starknet-sepolia"`).
  Choose a Starknet Sepolia RPC on the login card (presets: local starknet-devnet, PublicNode, ZAN; none is used before
  you choose), sign in with Argent X or Braavos, then create and deploy an IcebergAccount in Admin. The class
  must already be declared on the network (`source/contracts-starknet/README.md`).
  Never type real keys or seed phrases: run records store the request text.

### 5.4 What is not in the repository

All of these are gitignored and live in `source/`.

| Path | Made by | Without it |
|---|---|---|
| `.venv/`, `target/` | you, steps 1 and 4 | nothing runs |
| `signer_data/`, `runs/`, `.tokens/` | the app (rules and send ledger, run records, Gmail token) | created on first use |
| `models/Llama-Prompt-Guard-2-86M/` | the full release, or you: copy it from the release or download it from Hugging Face (gated) | extraction from untrusted text is refused; typed requests still work |
| `tor/` | the release, or you: unpack the Tor Expert Bundle so `tor/tor/tor(.exe)` exists | the app reports Tor as missing |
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

Every download is checked against its sha256 in `source/deps/manifest.toml`; details in
[`source/packaging/README.md`](source/packaging/README.md).

## 6. Running the tests

From the repository root with the venv active. The test categories, commands and what each suite does not cover are in
[`tests/README.md`](tests/README.md); every result is in [`tests/results.md`](tests/results.md).

```powershell
# Unit and integration tests (models replaced by fakes; offline)
python -m pytest tests/unit -q
$env:RUN_OLLAMA = "1"; python -m pytest tests/unit -q   # adds the live-model tests (both Ollama servers running)
# Signer tests on a local anvil need, once: cd source/contracts; forge build; cd ../..; npm --prefix source/wallet ci

# Benchmark harness self-tests (also part of tests/unit)
python -m pytest tests/unit/benchmarks -q

# Unified benchmark: suites S1–S7 (malicious content, user wording, hijacked planner, poisoned files, multi-turn,
# secrets, adaptive attacker) at depth D1 (scripted models), D2 (real models), D3 (real signer + PolicyWallet on anvil)
python tests/benchmarks/run.py --suite all --depth D1 --config all --out-dir <folder>

# Contracts
cd source/contracts; forge test; cd ../..
# Starknet contract (Linux or WSL; scripts/devnet_check.py needs a running starknet-devnet)
cd source/contracts-starknet; snforge test; cd ../..
# Starknet engine tests against starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET (skipped without it);
# the signer and graph tests also need the contract's scarb build output (it has the test token)
$env:ICEBERG_STARKNET_ARTIFACTS = "<checkout>\source\contracts-starknet\target\dev"
python -m pytest tests/unit/test_starknet -q
# Starknet benchmarks: the real-model cases on Starknet, and a compromised session key on-chain (docs/starknet.md)
python tests/benchmarks/starknet/run_real_model.py legit --pg default --out-dir <folder>
python tests/benchmarks/starknet/onchain_compare.py --agent-account <Agent Account build> --out <file>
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
| Latency of a typed request | about 5 s typical, about 23 s worst case on a cold model. Live ablation p50 6.6 s, almost all of it the planner; `verify()` p50 0.17 ms |
| Deterministic stages (T1, scripted planner) | sanitize 7.0 ms, verify 1.1 ms, interpret 26.7 ms incl. anvil RPC, sign 0.06 ms |
| Password check (scrypt N=2^17) | about 0.5 s |
| Gas of one PolicyWallet ETH send (anvil) | 68,637 |
| Tor | first bootstrap about 85 s; a restart with the kept data directory about 3 s |

## 8. Licences

The Rust workspace declares MIT for the UI and engine host crates. `source/contracts-starknet/` is MIT and keeps the
notice of the starknet-agentic Agent Account it started from (`source/contracts-starknet/NOTICE`).
Third-party models and datasets keep their own licences (Llama Prompt Guard 2: Llama 4 Community License).
