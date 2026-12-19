# Iceberg SDK

The wallet's security checks as a library, for an agent or app that wants Iceberg's review before it signs a
payment. The checks are the same code the desktop wallet runs, not a copy: if a rule changes in the wallet, it
changes here too.

```python
from iceberg_sdk import Wallet, verify_intent, prepare_transaction, review_transaction

wallet = Wallet(address="0x…", balance_wei=2 * 10**18, contacts={"bob": "0x…"},
                history=[{"to": "0x…"}],                        # earlier confirmed payments
                contact_dates={"0x…": "2026-01-02T00:00:00Z"})  # when each contact was added or changed

intent = verify_intent("send 0.1 ETH to bob", wallet)
if not intent.ok:
    print(intent.problems)          # e.g. ('a time or schedule',)
else:
    proposal = prepare_transaction(intent, wallet)
    review = review_transaction(proposal, wallet, policy=None)   # or a signing.PolicyEngine
    if review.verdict in ("ALLOW", "FLAG"):
        show(review.flags)          # FLAG: show these to the person before they approve
        sign(review.transaction)    # {"to", "value", "data", "chainId"}, exactly what was reviewed
    else:
        print(review.reply)         # what the wallet would tell the person
```

| Call | What it runs | Model? |
|---|---|---|
| `verify_intent(text, wallet)` | The deterministic intent reader (`access_layer.stage4_intent`), the draft and negation stops (`agent.clarification`) and the request capabilities (`security.capabilities`). | No |
| `prepare_transaction(intent, wallet)` | Builds the plan the executor would run. The recipient and the amount are cited as spans of the typed words. For tokens it uses `llm.direct_plans.asset_plan`. | No |
| `review_transaction(proposal, wallet, policy)` | Stage 6 (`access_layer.validate_transfer`: every rule, verdict and reply the app uses), an ETH balance check, then the owner's Cedar spending rules when given. | No |

Verdicts:
- **ALLOW**: no findings.
- **FLAG**: allowed, but `flags` must be shown first. Examples: a first-time recipient, a recently changed contact, an address that is not in the book.
- **CLARIFY**: ask `reply`.
- **REJECT**: nothing to sign, and `reply` says why.

`digest` binds an approval to exactly the review it was given for.

Limits:
- One payment per request, in ETH or a token in `signing.contract_actions.TOKENS`.
- There is no key and no network access in the SDK. It never signs or sends, and it does not check token balances.
- Spending rules are applied to ETH payments only. For token rules, use `signing.TransactionSecurityModule`.
- The model-backed parts of the wallet are not in the SDK: the planner, reading email, and Prompt Guard. Text that is not the person's own typing (email, web pages, documents) must not be passed to `verify_intent` as if they had typed it.

Tests: `tests/unit/test_sdk.py`.
