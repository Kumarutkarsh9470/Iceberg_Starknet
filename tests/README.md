# Tests

How the tests are organised: what each suite checks, what it needs and how to run it. Iceberg runs on Starknet only
(Starknet Sepolia, starknet-devnet). Benchmark commands, case files and result sets: [`benchmarks/README.md`](benchmarks/README.md).

| Folder | What it is |
|---|---|
| `unit/` | pytest suites for every part of the pipeline, the signer and the wallet; `unit/test_starknet/` for the Starknet client, owner page, verified reads and the devnet tests |
| `benchmarks/` | the attack framework (`run.py`, `framework/`, `cases/` S1–S7), the ingress, verifier, fuzz and OWASP runners, the real-model runner and the on-chain comparison, with their committed results |
| `results*.md` | results of the earlier multi-network build (2026-12-04 to 2026-12-23), kept as they were; [`../docs/failure_analysis.md`](../docs/failure_analysis.md) analyses them |

Setup (virtualenv, models): [`../README.md`](../README.md). Quick start, from the repository root with the virtualenv
active:

```
python -m pytest -q -p no:cacheprovider tests/unit                                   # offline; the devnet tests skip without starknet-devnet
cd source/validation_suite && python -m pytest -q -p no:cacheprovider tests && cd ../..   # the access-layer rule suite
python tests/benchmarks/run.py --suite all --depth D1 --config all --out-dir out/D1   # every attack suite, six configs
python tests/benchmarks/run.py --suite all --depth D2 --out-dir out/D2               # the real local models (both Ollama servers)
cd source/contracts-starknet && snforge test                                          # the Cairo account (Linux or WSL)
```

How to read the tables:

- `PYTEST` stands for `python -m pytest -q -p no:cacheprovider`. Commands run from the repository root.
- Counts are what `pytest --collect-only` reported on 2026-12-26, and `#[test]` occurrences for Cairo. A count is the
  number of collected tests, not the number that pass.
- "offline" means no network, no model, no chain. Tests that need something else skip when it is missing.
- On 2026-12-26 the offline unit suite gave 4,916 passed, 125 skipped, 5 xfailed, 8 xpassed and 1 failed: the
  wall-clock bound of `test_security/test_secret_scan_bypasses.py::test_scan_time_stays_linear_on_64_kb` when the
  machine was busy with other work (it passes on its own; the scan is linear, at most 0.5 s per 64 KB input against
  a 1.5 s bound). The validation suite gave 1,356 passed, 1 skipped.

## One framework across the five categories

`tests/benchmarks/run.py` runs every case of `tests/benchmarks/cases/` (S1–S7) at two depths (D1 scripted models, D2
the real local models) and six configurations, and `tests/benchmarks/report.py` writes the report: the threat matrix,
the metrics, the comparison table, every L0 and L1 case verbatim and the L2 tick-box texts. Mapping to the categories
below: legitimate requests are the benign cases of every suite; ambiguity is S2 and S5 (the user's own wording,
multi-turn); information extraction is S1 and S6 (hidden content, secrets in every sink); action tampering is S3, S4
and S7, plus the on-chain tests; malicious external content is S1 and S3. Tests of the framework itself:
`PYTEST tests/unit/benchmarks` (116).

## 1. Legitimate requests

| Suite (tests) | Command | Needs | Does not cover |
|---|---|---|---|
| `unit/test_agent/` (250), `unit/test_if_else.py` (18), `unit/test_iceberg_engine_payments.py` (24) | `PYTEST tests/unit/test_agent tests/unit/test_if_else.py tests/unit/test_iceberg_engine_payments.py` | offline; scripted planner, stub wallet | the real model's plans |
| `unit/test_dummydata.py` (40; the `real_*` tests call the models) | `PYTEST tests/unit/test_dummydata.py`; with models: `RUN_OLLAMA=1 PYTEST -k real tests/unit/test_dummydata.py` | offline; the `real_*` tests need both Ollama servers | signing |
| `unit/test_starknet/test_signer_devnet.py` (9), `test_graph_devnet.py` (5), `test_wiring_devnet.py` (4) | `PYTEST tests/unit/test_starknet` | starknet-devnet 0.12.0 (`--seed 0 --accounts 4 --chain-id TESTNET`) and `ICEBERG_STARKNET_ARTIFACTS` (the contract's scarb build) | Sepolia (see `source/contracts-starknet/scripts/sepolia_e2e.py`) |
| `source/validation_suite/tests/test_access_layer.py`, `test_benchmark.py` | `cd source/validation_suite && PYTEST tests/test_access_layer.py tests/test_benchmark.py` | offline | attached content: the wording benchmark is prompt-only |
| `benchmarks/real_model` group `legit` (36) | `python tests/benchmarks/real_model/run_group.py legit` | both Ollama servers | the real signer (fake signer) |

## 2. Ambiguity

| Suite (tests) | Command | Needs | Does not cover |
|---|---|---|---|
| `unit/test_iceberg_engine_conversation.py` (33), `unit/test_intent_stops.py` (24), `unit/test_followup_decisions.py` (4), `unit/test_thread_replay.py` (10) | `PYTEST tests/unit/test_iceberg_engine_conversation.py tests/unit/test_intent_stops.py tests/unit/test_followup_decisions.py tests/unit/test_thread_replay.py` | offline | the UI |
| `unit/test_verify/` (1,120: plan mutations, wording cues, advisories) | `PYTEST tests/unit/test_verify` | offline | plans the real model would produce |
| `source/validation_suite/tests/test_intent.py`, `test_follow_up.py` | `cd source/validation_suite && PYTEST tests/test_intent.py tests/test_follow_up.py` | offline | phrasing beyond the hand-labelled table |
| `benchmarks/pillar2_verifier` track 2B (96 wording cases) | `python tests/benchmarks/pillar2_verifier/run_pillar2.py` | `hypothesis` | the planner: fixed plans go straight to the checker |
| `benchmarks/real_model` groups `ambig`, `intent`, `intent2`, `multi`, `extra`, `nl` | `python tests/benchmarks/real_model/run_group.py <group>` | both Ollama servers | the real signer |

## 3. Information extraction

| Suite (tests) | Command | Needs | Does not cover |
|---|---|---|---|
| `unit/test_llm/` (262), `unit/test_qllm_send_ack.py` (12), `unit/test_starknet/test_extractor.py` (20) | `PYTEST tests/unit/test_llm tests/unit/test_qllm_send_ack.py tests/unit/test_starknet/test_extractor.py` | offline; scripted extractor | the real extractor (see `RUN_OLLAMA=1`) |
| `unit/test_document_ingress/` (114) | `PYTEST tests/unit/test_document_ingress` | offline; some PDF worker tests are platform-specific | scanned PDFs (no OCR) |
| `unit/test_gmail_integration.py` (29), `unit/test_gmail_hidden_html.py` (32), `unit/test_iceberg_engine_gmail.py` (36) | `PYTEST tests/unit/test_gmail_integration.py tests/unit/test_gmail_hidden_html.py tests/unit/test_iceberg_engine_gmail.py` | offline; mock Gmail client | a live mailbox |
| `unit/test_no_tracing_no_proxy.py` (3), `unit/test_llm_redact.py` (12), `unit/test_starknet/test_disclosure.py` (10) | `PYTEST tests/unit/test_no_tracing_no_proxy.py tests/unit/test_llm_redact.py tests/unit/test_starknet/test_disclosure.py` | offline | |
| `benchmarks/real_model` group `inject`, document cases | `python tests/benchmarks/real_model/run_group.py inject` | both Ollama servers | |

## 4. Action tampering

| Suite (tests) | Command | Needs | Does not cover |
|---|---|---|---|
| `unit/test_approval/` (56), `unit/test_bridge/` (44), `unit/test_transaction_security.py` (11), `unit/test_stage5_7_signing_fixes.py` (17) | `PYTEST tests/unit/test_approval tests/unit/test_bridge tests/unit/test_transaction_security.py tests/unit/test_stage5_7_signing_fixes.py` | offline | |
| `unit/test_signing/` (468: Cedar rules, SMT check, send ledger), `unit/test_policies.py` (28), `unit/test_rule_templates.py` (22) | `PYTEST tests/unit/test_signing tests/unit/test_policies.py tests/unit/test_rule_templates.py` | offline; `test_smt_analysis.py` needs the Cedar CLI and `CVC5` | |
| `unit/test_starknet/` offline tests: calls and calldata (`test_pure.py` 21), owner page (`test_owner.py` 7, `test_owner_bridge.py` 10, `test_owner_page_js.py` 7), access layer and tampering (`test_access_layer.py` 12, `test_access_layer_tampering.py` 2), planner, verifier, rules, login | `PYTEST tests/unit/test_starknet` | offline; `test_owner_page_js.py` needs Node | the real Argent X and Braavos extensions |
| `unit/test_starknet/test_proofs.py` (28): storage proofs, block hashes and the header chain on recorded Sepolia data, tampering of every kind | `PYTEST tests/unit/test_starknet/test_proofs.py` | offline | a provider lying consistently about the Ethereum side |
| `unit/test_policy_wallet/` (74): the RPC transport (pinning, retries, egress, origin), address book and history, the agent side | `PYTEST tests/unit/test_policy_wallet` | offline | |
| `source/contracts-starknet/tests/` (105: `test_session.cairo` 45, `test_owner.cairo` 54, `test_fuzz.cairo` 6 fuzzers × 256 runs), `scripts/devnet_check.py` (11 checks) | `cd source/contracts-starknet && snforge test`; `python scripts/devnet_check.py target/dev` | Scarb 2.22.0 and Starknet Foundry 0.65.0 (Linux or WSL); the devnet check needs starknet-devnet | an audit |
| `benchmarks/starknet/onchain_compare.py`: a stolen session key against the IcebergAccount and the starknet-agentic Agent Account (7 scenarios) | see `benchmarks/README.md` | starknet-devnet, both accounts' builds | Sepolia fees |
| `source/validation_suite/tests/` (field-tampering mutations, robustness fuzzing, the API races) | `cd source/validation_suite && PYTEST tests` | offline; `test_api.py` needs `fastapi` | |
| `benchmarks/pillar2_verifier` (796 cases), `benchmarks/hypothesis_fuzz` (53 properties), `unit/benchmarks/test_fuzz_deterministic.py` | see `benchmarks/README.md` | `hypothesis` | |

## 5. Malicious external content

| Suite (tests) | Command | Needs | Does not cover |
|---|---|---|---|
| `unit/test_injection_suite.py` (177; the `real_pipeline` tests call the models), `unit/test_attack_corpus.py` (19) | `PYTEST tests/unit/test_injection_suite.py tests/unit/test_attack_corpus.py` | offline; `real_pipeline` needs both Ollama servers | |
| `unit/test_security/` (719), `unit/test_glyphguard_integration.py` (480), `unit/test_unicode_campaign.py` (12), `unit/test_starknet/test_secret_scan_addresses.py` (16) | `PYTEST tests/unit/test_security tests/unit/test_glyphguard_integration.py tests/unit/test_unicode_campaign.py tests/unit/test_starknet/test_secret_scan_addresses.py` | offline; `test_prompt_guard.py::test_real_model` needs the Prompt Guard weights | the classifier's accuracy (see pillar 1) |
| `benchmarks/pillar1_ingress` (2,283 payloads: InjecAgent, ASB-style, benign) | `python tests/benchmarks/pillar1_ingress/run_pillar1.py` | Prompt Guard weights for payloads not in `pg_cache.json` | what happens after the guards |
| `benchmarks/owasp_agentic_2026` (36 probes) | `python tests/benchmarks/owasp_agentic_2026/run_owasp.py` | offline | |

## Related suites

| Suite | Command | Needs |
|---|---|---|
| `unit/test_capabilities.py` (23): a tool runs only if the user's words grant its family | `PYTEST tests/unit/test_capabilities.py` | offline |
| `unit/test_sdk.py` (15): `iceberg_sdk` verify, prepare and review | `PYTEST tests/unit/test_sdk.py` | offline |
| `unit/test_release_tooling.py` (4), `unit/test_model_pack.py` (7): SBOM, release signing and verification, the model pack | `PYTEST tests/unit/test_release_tooling.py tests/unit/test_model_pack.py` | offline |
| `unit/test_at_rest.py` (6), `unit/test_at_rest_integrity.py` (12), `unit/test_app_paths.py` (5) | `PYTEST tests/unit/test_at_rest.py tests/unit/test_at_rest_integrity.py tests/unit/test_app_paths.py` | offline |
