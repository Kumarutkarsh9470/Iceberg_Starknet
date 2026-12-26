# Property-Based Fuzzing & ReDoS Audit — Hypothesis Suite (`6.170.15`)

<!-- NUMBERS:BEGIN generated from the results json by benchmarks/report_numbers.py; do not edit by hand -->
## Numbers

Generated from `results_hypothesis_fuzz.json`. That json was produced at commit `e2afd3b3` (2026-12-26T04:21:52+00:00, 67.3 s); the tree had uncommitted changes under src/, benchmarks/ or fixtures/, so this is not a result of that commit alone. Harness errors in the json: 0. The text below this block was written by hand and is not regenerated: where it disagrees, this block is what the json says.

- profile `iceberg_deep`, max_examples 500, hypothesis 6.170.15, python 3.12.10
- properties run: 53; passed: 53; examples generated: 23233
- bug candidates confirmed: 0; known issues reproduced: 0; new unexpected failures: 0
- regex inputs over 50 ms end to end: 0
<!-- NUMBERS:END -->

The text below is written by hand for the Starknet-only version. The counts are in the Numbers block above; where
the two disagree, the block is what the json says.

Command: `python tests/benchmarks/hypothesis_fuzz/run_fuzz.py --profile deep` (offline, about 70 s;
`iceberg_deep`: 500 examples per property, `derandomize=True`; `--profile ci`: 100). The properties are in
`properties.py`, the input strategies in `strategies.py`. The fast gate runs them in
`tests/unit/benchmarks/test_fuzz_deterministic.py`.

## 1. Surfaces

| Surface | Modules | What the properties assert |
|---|---|---|
| `S1` Ingress & guards | `security.pipeline`, `unicode_policy`, `secret_scan`, `spotlight`, `guard`, `extractor` | sanitize keeps its contract and fails closed on disallowed Unicode; secret redaction is complete and idempotent (also with a key next to a mnemonic); spotlight delimiters cannot be forged; the extractor's message boundary holds and its reply parser is total; the guard scan respects trust labels |
| `S2` Verifier & wording | `verify.sketch`, `cues`, `trace`, `provenance`, `checks` | sentence and user-view invariants; `verify()` always returns a status, enforces plan bounds and rejects a value from hidden text; "send to dave, not carol" is flagged |
| `S3` Multi-turn & threads | `agent.answer_merge`, `access_layer.clarification_handling.thread` | merging an answer is total and sound and never merges a retraction ("hold off"); a sealed thread detects any change, its MAC binds the turn, its age checks and 600 s expiry are exact, a malformed envelope gives problems instead of an exception, and a question id cannot be answered twice |
| `S4` Lattice, ops & Starknet calls | `core.labels`, `executor.ops`, `check`, `access_layer.helpers` (lookalike), Stage-6 `R8`, `starknet_wallet.calls` | the label lattice laws; arithmetic is commutative with exact error codes; fractions are bounded; comparison is a total order; lookalike algebra on 64-digit Starknet addresses (case, the `0x`/`0X` prefix and leading zeros never matter) and R8 rejects every generated lookalike; a Starknet ERC-20 `transfer` call round-trips its u256 amount, refuses an out-of-range felt, amount or selector, and `__execute__` calldata decodes back to the same calls |
| `S5` Approval & IPC | `approval.models`, `approval.node`, `iceberg_engine`, `llm.planner.parse_output` | the approval digest's properties; evaluation fails closed (including NaN expiry); the IPC request parser rejects overflow floats and lone surrogates; scrubbing is total and idempotent; the planner output parser is total |
| `R` ReDoS | the six slowest regexes (raw and through `verify`, `merge`, `build_sketch`, `guard.scan`) | timing targets with a hard ceiling; no pattern takes over 50 ms inside an end-to-end call at the input caps (16,000 characters) |

Properties named `probe_*` re-run inputs that once broke the code (earlier fixes); they pass when the old failure
does not come back.

## 2. Found and fixed while porting to Starknet

- **Lookalike canonicalization and the `0X` prefix.** `S4.lookalike_algebra` generated an address written with an
  upper-case `0X` and found that `access_layer.helpers` compared it differently from the same address with `0x`.
  `_canon` now lower-cases the whole string before canonicalizing, so case never matters, the prefix included.

## 3. Scope

- The properties test the deterministic Python code. The models, the Cairo account and the network are not fuzzed
  here; the Cairo account has its own snforge fuzz tests (`source/contracts-starknet/tests/test_fuzz.cairo`).
- The ReDoS sweep times regexes on this machine; the 50 ms threshold is a budget, not a proof of linear time.
