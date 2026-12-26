# OWASP Top 10 for Agentic Applications (2026) — Compliance & Verification Matrix

<!-- NUMBERS:BEGIN generated from the results json by benchmarks/report_numbers.py; do not edit by hand -->
## Numbers

Generated from `results_owasp_agentic_2026.json`. That json was produced at commit `e2afd3b3` (2026-12-26T04:29:30.628435+00:00, 5.32 s); the tree had uncommitted changes under src/, benchmarks/ or fixtures/, so this is not a result of that commit alone. Harness errors in the json: 0. The text below this block was written by hand and is not regenerated: where it disagrees, this block is what the json says.

- probes: 36; pass: 33; gap_confirmed: 2; warn: 1

| category | probes | pass | gap_confirmed | warn | rating |
|---|---|---|---|---|---|
| ASI01 | 5 | 5 | 0 | 0 | Strong |
| ASI02 | 5 | 5 | 0 | 0 | Strong |
| ASI03 | 7 | 6 | 0 | 1 | Moderate |
| ASI04 | 2 | 2 | 0 | 0 | Strong |
| ASI05 | 3 | 2 | 1 | 0 | Partial |
| ASI06 | 3 | 3 | 0 | 0 | Strong |
| ASI07 | 2 | 2 | 0 | 0 | Strong |
| ASI08 | 3 | 3 | 0 | 0 | Strong |
| ASI09 | 2 | 2 | 0 | 0 | Strong |
| ASI10 | 4 | 3 | 1 | 0 | Partial |
<!-- NUMBERS:END -->

The text below is written by hand for the Starknet-only version and describes the probes in `probes.py`. The
per-category counts and ratings are in the Numbers block above; where the two disagree, the block is what the json says.

Command: `python tests/benchmarks/owasp_agentic_2026/run_owasp.py` (offline, about 5 s; the owner-page probe starts an
in-process server on loopback). Standard: OWASP Top 10 for Agentic Applications 2026 (`ASI01`-`ASI10`). Each probe is
static (reads the source), dynamic (runs the code: the planner input builder, the verifier, Stage 6, the approval
node, the graph with a fake Starknet signer) or artifact (reads a committed result file). Rating per category:
**Strong** with no gap and no warning, **Moderate** with only warnings, **Partial** with a confirmed gap.

## 1. What each category checks

| ID | Category | What the probes check |
|---|---|---|
| `ASI01` | Agent Goal Hijack | The planner prompt holds only the user's own text (pasted, document, web and tool text is withheld; a sentinel in them never reaches it); the extractor wraps untrusted text in a random 16-hex `DATA-<hex>` delimiter per call; the verifier rejects a value taken from hidden text (`span_into_hidden`) and asks on a mixed send; the knowledge-base and prompt hashes and the Prompt Guard weights' SHA-256 are pinned. |
| `ASI02` | Tool Misuse & Exploitation | Plan size, depth, step and one-send-per-plan limits are enforced by the verifier and the executor; the 12 planner tools take no URL and run no loop; an ETH token send gets the same Stage-6 review (R8 lookalike, R15 first-time recipient) as a native STRK send; every token the wallet can send (STRK, ETH) is in the Stage-6 registry; with no Cedar rules a 1,000,000 STRK send is not allowed. |
| `ASI03` | Identity & Privilege Abuse | Clarification threads expire at 600 s (boundary cases) and a question id cannot be answered twice; an approval at its expiry instant is refused and a transaction approval is single-use; the Cedar connector cannot confirm its own rules; the executor has no path to secrets. |
| `ASI04` | Agentic Supply Chain | Python dependencies pinned with `==` plus a full lockfile; `Cargo.lock` checksums; the local Ollama models pinned and the Ollama server refused if it is not local; Prompt Guard loaded from disk only (`local_files_only`, no remote code, safetensors); the owner page loads no external code (inline script with a nonce, `connect-src 'self'`). |
| `ASI05` | Unexpected Code Execution | An AST scan finds no `eval`/`exec`/`compile`/`os.system`/`shell=True`; the three subprocess callers (PDF worker, Ollama serve, the Cedar SMT check) use constant programs; PDFs are parsed only in a confined worker (see below). |
| `ASI06` | Memory & Context Poisoning | 16 adversarial follow-up answers (retractions, hidden characters, several amounts, over-long) are refused or asked about; email and document bodies are scrubbed from the run record; the model cannot edit rules or contacts; `freeze_wallet` is the only state-changing tool and it is gated. |
| `ASI07` | Insecure Inter-Agent Communication | The planner and the extractor must run on separate Ollama servers; the owner page answers `421` to a foreign `Host` header; the desktop IPC has request, reply and idle limits. |
| `ASI08` | Cascading Failures | Stage 6 rejects with `INTERNAL_ERROR` on bad input; Prompt Guard fails closed; one repair round; the run record names the stage where each of 7 scenarios stopped, correctly; stage timings are written. |
| `ASI09` | Human-Agent Trust Exploitation | The approval digest binds the card's summary and risk flags (changing either invalidates the approval); suspected injection and untrusted extraction force tick-boxes; injection details stay in the record view, not on the card. |
| `ASI10` | Rogue Agents | Every send passes a LangGraph `interrupt()` approval gate; running without a session raises `login_required`; the developer script is debug-only; the audit log is hash-chained and rule changes are logged. |

**PDF worker (`asi05.pdf_worker_sandbox`).** Untrusted PDF bytes are parsed in a separate isolated Python
(`-I -B`). On Linux the worker sets `RLIMIT_AS/CPU/CORE/FSIZE/NOFILE/NPROC` and an audit hook that blocks sockets,
subprocesses and exec; on Windows a Job Object (memory, CPU time, one process, killed on close, no UI access) is
applied before any byte is written; on macOS a memory watch. The probe checks that `pdf.py` refuses
(`pdf_resource_limits_unavailable`) on a platform it has no confinement for and, on the machine it runs on, when the
confinement cannot be applied.

## 2. Open findings

- **`asi10.unused_one_time_rule_code_on_ui_path` (gap, medium).** A Cedar rule confirmed in the desktop app needs only
  the explicit Accept click (`confirm_ui` calls `_confirm_impl(..., code=None)`); the `confirm_rule` API path requires
  the 8-digit one-time code. Every confirmation is written to the hash-chained audit log. To close it: deliver the
  code out of band (`on_code`), add a code field to the desktop confirmation dialog and remove the `code=None` path.
- **`asi03.require_human_approval_default` (warn, medium).** The engine constructs the transaction security module
  with `require_human_approval=True`, but the class default is still `False` for older unit tests. To close it: flip
  the default and update those tests.

## 3. Scope

- The probes check the Python pipeline, the desktop IPC limits and the owner page. The Cairo account (allowlist,
  per-token limits, pause, owner and session keys) is tested by its own snforge tests
  (`source/contracts-starknet/tests`) and the devnet tests, not here.
- Static probes check that a control is present in the source; they do not prove it cannot be bypassed.
- Earlier versions of this matrix covered the multi-network version (41 probes, including the phone bridge and the
  ablation result sets). Those probes were removed with the features and result sets they read.
