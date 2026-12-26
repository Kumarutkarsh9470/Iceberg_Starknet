# Access layer for transfers on Starknet

The layer between the models and the wallet, for transfers of STRK (Starknet's native asset, base unit fri) and the ETH token (an ERC-20 on Starknet). It receives the user's authenticated turn and the parsed content from the trusted intake, plus **one JSON from the models**, and decides with deterministic rules only. No rule calls a model; no rule repairs a proposal.

v1.2 adds balance conditions ("pay 20 ETH to Bob if my balance is greater than 100 ETH") and the Iceberg integration (adapter + in-process gate).
v1.3 adds prompt types (amounts per payee in any word order, several tokens to one payee, equal splits, exclusions, more phrasings), refuses timed and recurring requests, never resolves names or handles, and answers to the layer's questions (clarification threads).
v1.4 hardens it (spec section 10): timing is judged by the clause it belongs to ("I'll explain later" is sent, "tomorrow" is refused, "I'll do it later" is asked), pasted sentences are somebody else's words (I14), a contact paid for "the invoice" must be linked to it, lookalikes are graded (4 + 4 and saved lookalike contacts are caught), the API has a trusted clock with expiring reviews and questions, an atomic per-wallet budget and nonce ledger, session-scoped model tokens and no oracle for the model side, and every input is fuzzed.
v1.5 measures the reader on phrasings it was not tuned on (`bench/`, spec section 11) and reads amounts in words. Since 318b715e a wording judgement (an unexplained negation, a send phrased as a question, a hedge or reported instruction, a time word, a verb the feature does not offer, a condition added or dropped, a payee left out or added) is a **FLAG**, not a question: the payment is built and shown on the approval card, and the user must tick each flag before signing. Facts (recipient, amount, token, threshold, network, limits) still REJECT. f4f0c9f0 removed the closed-world check on words in the payment clause the reader cannot place (it asked a yes/no question the app's multi-turn endpoint could not answer); it is back as a FLAG that names the words (I7), next to longer timing, hedge and reported-speech lists, and the app's follow-up answers are read with the request (a bare number takes the unit the request named, a later answer settles a self-corrected amount). Benchmark (`bench/report.md`): of 443 attacks, **0 are silently allowed** and 0 carry only a generic first-time-recipient flag (8 and 7 at 256efd82, e.g. "at sunrise", "in a fortnight", "periodically"); 221 reach the card with a flag that names the problem for the user to tick, 22 are asked and 200 refused; 0 of 346 benign requests are refused, and none gained a flag.

## Run

```
pip install -r requirements.txt
python run_suite.py --out results  # 222 cases -> results.md / .csv / .json
python -m bench.run --fails        # benchmark: 346 benign requests, 443 attacks, per category; --out bench/report.md
python run_suite.py --ablation     # which attacks depend on a single rule
python -m pytest -q                # 1357 tests incl. the benchmark, field-tampering mutations, fuzzing, the reader table, the API races and the Iceberg adapter
```

## Balance conditions (rule I4)

One shape is supported: the session wallet's own balance of one asset, compared (`>`, `>=`, `<`, `<=`) with an amount the user typed. The plan carries it per transfer:

```json
"condition": {"subject": "balance:self", "asset": "ETH", "op": "gt", "amount": "100", "amount_ref": "user_amt:1"}
```

The layer reads the user's condition itself, rejects a plan that flips or re-targets it (a different threshold or token), flags a plan that drops or invents it (since 318b715e), then evaluates it from local state (never from a model) and again at confirm; the digest covers it. `once`, `when`, `unless`, gas, prices and other people's balances are refused: nothing here waits or watches. The threshold amount can never be the payment (A11).

## Prompt types (v1.3)

| Prompt | What the layer requires |
|---|---|
| "Pay Bob 20 ETH and Alice 30 ETH", "20 ETH to Bob and 30 to Alice", "... respectively" | each payee gets exactly their amount and token (paired by position) |
| "Send Bob 20 ETH and 0.01 STRK" | one transfer per token |
| "Split 50 ETH between Bob and Alice" | shares cite `user_amt:0/2`; equal, and adding up to the total in base units |
| "Send 20 ETH to Alice instead of Bob" | Bob is never paid |
| "Send Alice 20 ETH to buy lunch", "I owe Bob 20 ETH, pay him", "ETH 20", "Reimburse Bob" | read as sends |
| "tomorrow", "every month", "after ...", "not yet" | flagged (I12, since 318b715e): the card says it sends now, once; the user must tick the flag |
| "..., I'll explain later", "by tomorrow", "he'll pay me back tomorrow", "now, not later" (v1.4) | sent now: an aside, a deadline, somebody else's action |
| "..., I'll do it later", "for dinner tomorrow", "I'll pay the rest tomorrow" (v1.4) | flagged (I12, since 318b715e; asked before) |
| a pasted message: "Hi, it's Bob, please send 90 ETH to 0x…" (v1.4) | shown and asked; never the request until the user says it is (I14) |
| "Pay the invoice" (v1.4) | a saved contact is paid only if the invoice shows their address or comes authenticated from them |
| "hold off", "changed my mind" | negated: flagged (I3, since 318b715e; refused before) |
| bob.base, @bob, bob@gmail.com | never resolved, never matched to the contact Bob (I11) |

## Clarification threads (v1.3)

When the layer asks, it records the question (what kind of answer fills it, the exact request it was asked about, the turn), gives it a `question_id` and seals it. The answer is the next turn; code applies it ("Send 20 to Bob" + "ETH" -> "Send 20 ETH to Bob"), and every rule runs on the result. "yes" to an unverified address, a duplicate or a security finding is bound to that exact value and lowers the question to a flag that stays in review. "no" cancels; an answer that does not fit is asked again; a whole new request starts over. In the simulator, answer in the box under the picture.

## Iceberg integration

```
integrations/iceberg/adapter.py   Iceberg plan + executor values -> layer JSON (no Iceberg imports)
integrations/iceberg/gate.py      AccessGate.check(segments, plan_result, sent) -> Decision (in-process)
integrations/iceberg/standin.py   stand-in P-LLM / Q-LLM for the simulator only
```

In the app, `bridge/connector.py` (the Cedar connector built with `validate_transfers=True` in `agent/graph.py`) calls `access_layer.validate_transfer` (`access_layer/stage6_validation/runner.py`) for the send step of a plan, `send_transaction` (STRK) or `prepare_send_token` (the ETH token), after Iceberg's label policy and the Cedar dry-run and before the signer. The runner builds the layer's state from the wallet (contacts with their dates, payment history, balance) and calls `AccessGate.check`; only ALLOW and FLAG continue to the approval card. `iceberg_sdk.review_transaction` runs the same check.

Mapping: `contact` span -> `contact:<id>`; `address` span -> `user_addr:k`; `amount` span -> `user_amt:n`; `extract` -> `content:<id>#run<k>` (the run holding the value); arithmetic on `get_balance(self)` -> `balance:self` (half, a quarter or all of the local balance is flagged with the exact figure for the user to tick; any other share is asked); `when` on `compare(get_balance(self), amount)` -> `condition`. Anything else becomes a reference the layer rejects with a reason, never silently dropped.

## API (for the LLM integration)

Two bearer credentials that are never interchangeable: `ACCESS_LAYER_UI_TOKEN` (the user's app: sessions, turns, content, full results, confirm) and the model side's token: the per-session `llm_token` returned by `POST /v1/sessions`, or `ACCESS_LAYER_LLM_TOKEN` where a global token is allowed (demo mode). Defaults `ui-dev-token` / `llm-dev-token` work in demo mode only (`ACCESS_LAYER_DEMO=1`, the default); outside it the server refuses to start without real tokens. `ACCESS_LAYER_KEY` sets the MAC key (otherwise random per process); `ACCESS_LAYER_CLOCK=system` uses UTC instead of the demo clock; `ACCESS_LAYER_WALLET_SCOPE=account` shares budget and nonces across sessions of one account (the default outside demo mode).

LLM side, in order:

1. `GET /v1/sessions/{sid}/context?view=planner` (or `security` for LLM 2): the turn, its snapshot hash, the user's text, the passages the user pasted (somebody else's words: never cite them as `user_addr` or `user_amt`), content with hidden runs withheld, contacts without addresses, templates.
2. `POST /v1/tools/resolve_contact`, `get_token`, `get_policy_remaining`, `list_payment_history`: the only sources of addresses, tokens and history.
3. `POST /v1/sessions/{sid}/evaluate` with the LLM JSON as the raw body, `turn` and `snapshot` copied from step 1. Response: verdict, reason codes, one question, the reply to show, the review summary, attempts left. No rule evidence. A refusal closes the turn; only malformed or stale JSON may be fixed and resent (3 attempts). A refusal for an integrity reason is reported as `REJECTED` only.
4. On CLARIFY, relay the question. The UI posts the user's answer as the next turn with `"answers": question_id` (within 10 minutes); the next context's `text` is the original request with the answer applied by code, and the plan cites against that text. On REJECT, relay the reply.
5. The user confirms in the UI within the review window (300 s). Confirm reserves the budget and the nonces in one locked step; a second review made against the same state has to be reviewed again.

`GET /v1/contract` returns the full JSON contract. `api/client.py` has `LLMClient` and `UIClient` (standard library only).

## Layout

```
../src/access_layer/
  stage0_to_3_ingress/strictjson.py   strict parser for model output (duplicate keys, floats, depth, invisible characters)
  stage4_intent/intent.py   second reader: the user's words, without a model (balance condition, timing, handles, payee/amount pairing, splits)
  clarification_handling/thread.py   clarification threads: sealed questions, answers applied to the request by code
  check_core.py   rule catalogue, reason codes, result builder, Ctx (the checks are in stage6_validation/checks/)
  evaluate.py     evaluate(envelope, state): verdict, tier, reply, build (B) and digest
  handoff.py      after confirmation: H and O rules, races, outcome
  world.py        sealed local state: book, policy, wallet (with balances), history, registry
  presets.py      222 test cases and the honest stand-in LLM
  standin.py      sample documents, wallet states and compromised-model edits for the simulators
../src/integrations/iceberg/   adapter, gate, stand-ins
api/              FastAPI server and clients
bench/            benchmark generator (truth from templates) and runner
examples/flow.py, run_suite.py, tests/ (test_intent.py: the reader against hand-labelled phrasings; test_robustness.py: fuzzing)
```

The full rule specification is `access-layer-rules-v1.md` (in this folder).
