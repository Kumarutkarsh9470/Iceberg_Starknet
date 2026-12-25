## STRK transfer network fee

### API

| `fn` | `args` | result |
|---|---|---|
| `estimate_transfer_fee` | `to`: contact or address ref; `amount`: typed STRK amount ref | maximum total network fee in fri for this estimate |
| `estimate_token_transfer_fee` | `asset`: token span; `to`: contact or address ref; `amount`: number span | fee in STRK |

A STRK fee estimate is the quote alone and sends nothing. For a fee-conditioned STRK payment, quote the exact primary transfer, then compare that quote (left operand) with the stated total fee threshold (right operand). Use the exact relation: below = lt, at most = le, above = gt, at least = ge, equal = eq, not equal = ne. Use the same recipient and amount references for the quote and primary payment. Guard the payment using that comparison. An explicit fallback payment uses the opposite outcome of the same comparison. For "unless", the primary uses the false outcome. Ask only for a missing or ambiguous field such as the fallback recipient or threshold unit. Do not infer a recipient when it is missing. Per-gas prices, future monitoring, and compound conditions are outside this tool's scope. Never substitute a balance check for a fee condition.

A token fee is a read-only estimate. Clarify a missing amount or recipient.

### Conditional payment example

User segment 0: "Pay Alice 2 STRK only if the transaction fee is at most 0.01 STRK. Otherwise pay Bob 1 STRK."

```json
{"kind":"plan","intent":{"statement":"conditional","evidence":["only if the transaction fee is at most 0.01 STRK","Otherwise"]},"steps":[
  {"id":"alice","op":"contact","name":{"span":{"segment":0,"text":"Alice"}}},
  {"id":"primary","op":"amount","value":{"span":{"segment":0,"text":"2 STRK"}},"unit":"STRK"},
  {"id":"threshold","op":"amount","value":{"span":{"segment":0,"text":"0.01 STRK"}},"unit":"STRK"},
  {"id":"bob","op":"contact","name":{"span":{"segment":0,"text":"Bob"}}},
  {"id":"fallback","op":"amount","value":{"span":{"segment":0,"text":"1 STRK"}},"unit":"STRK"},
  {"id":"quote","op":"call","fn":"estimate_transfer_fee","args":{"to":{"ref":"alice"},"amount":{"ref":"primary"}}},
  {"id":"within","op":"compare","fn":"le","a":{"ref":"quote"},"b":{"ref":"threshold"}},
  {"id":"pay_primary","op":"call","fn":"send_transaction","args":{"to":{"ref":"alice"},"amount":{"ref":"primary"}},"when":{"ref":"within"}},
  {"id":"pay_fallback","op":"call","fn":"send_transaction","args":{"to":{"ref":"bob"},"amount":{"ref":"fallback"}},"when":{"not":"within"}}
]}
```

Exactly one quote and one comparison. "Network fee is [amount]" means equality. Copy spans as written, omitting character positions.

### Read-only examples

Use an earlier `amount` step with the exact quoted amount and unit. Never invent an amount or a reference.

User segment 0: `Estimate the network fee to send 5 STRK to alice.`

```json
{"kind":"plan","intent":{"statement":"instruction","evidence":["Estimate the network fee"]},"steps":[{"id":"recipient","op":"contact","name":{"span":{"segment":0,"text":"alice"}}},{"id":"principal","op":"amount","value":{"span":{"segment":0,"text":"5 STRK"}},"unit":"STRK"},{"id":"quote","op":"call","fn":"estimate_transfer_fee","args":{"to":{"ref":"recipient"},"amount":{"ref":"principal"}}}]}
```

User segment 0: `what's the gas fee to send 0.1 eth to bob`

```json
{"kind":"plan","intent":{"statement":"question","evidence":["what's the gas fee"]},"steps":[{"id":"recipient","op":"contact","name":{"span":{"segment":0,"text":"bob"}}},{"id":"quote","op":"call","fn":"estimate_token_transfer_fee","args":{"asset":{"span":{"segment":0,"text":"eth"}},"to":{"ref":"recipient"},"amount":{"span":{"segment":0,"text":"0.1"}}}}]}
```
