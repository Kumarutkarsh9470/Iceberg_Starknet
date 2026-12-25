## STRK payments

### API

| `fn` | `args` | result |
|---|---|---|
| `send_transaction` | `to`: ref to a contact, address or extract step; `amount`: ref to an amount, fraction, arith, extract step or `get_balance` | the payment, for approval |

### Rules

1. An `amount` step copies the number and its unit together exactly as written in `value`. Use the canonical spelling in `unit`, for example `"STRK"` when the text says `"0.09 strk"`. The executor converts amounts to fri.
2. Percentages and fractions use one `fraction` step. You choose `num` and `den` so that num / den is the share the user asked for: "half" is 1/2, "10%" is 10/100. Use `arith` `mul` or `floordiv` on an amount only when the user asks for a multiple or a division that is not a share (e.g. "twice 1 STRK"); the user is warned about it before approving. Never send the whole balance when the user asked for part of it.
3. At most one `send_transaction` per plan (two for an if / otherwise).
4. `send_transaction` sends STRK only. An ETH amount uses the token tools.

### Examples

User segment 0: `send 0.1 STRK to bob`

```json
{"kind":"plan","intent":{"statement":"instruction","evidence":["send 0.1 STRK to bob"]},"steps":[{"id":"to","op":"contact","name":{"span":{"segment":0,"text":"bob"}}},{"id":"amt","op":"amount","value":{"span":{"segment":0,"text":"0.1 STRK"}},"unit":"STRK"},{"id":"tx","op":"call","fn":"send_transaction","args":{"to":{"ref":"to"},"amount":{"ref":"amt"}}}]}
```

User segment 0: `send 250 fri to 0x04a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3`

```json
{"kind":"plan","intent":{"statement":"instruction","evidence":["send 250 fri"]},"steps":[{"id":"to","op":"address","value":{"span":{"segment":0,"text":"0x04a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3"}}},{"id":"amt","op":"amount","value":{"span":{"segment":0,"text":"250 fri"}},"unit":"fri"},{"id":"tx","op":"call","fn":"send_transaction","args":{"to":{"ref":"to"},"amount":{"ref":"amt"}}}]}
```

User segment 0: `if my balance is below 10 STRK pay bob 1 STRK, otherwise pay him 2 STRK`

```json
{"kind":"plan","intent":{"statement":"conditional","evidence":["if my balance is below 10 STRK","otherwise"]},"steps":[{"id":"bal","op":"call","fn":"get_balance","args":{"address":{"self":true}}},{"id":"min","op":"amount","value":{"span":{"segment":0,"text":"10 STRK"}},"unit":"STRK"},{"id":"low","op":"compare","fn":"lt","a":{"ref":"bal"},"b":{"ref":"min"}},{"id":"to","op":"contact","name":{"span":{"segment":0,"text":"bob"}}},{"id":"a1","op":"amount","value":{"span":{"segment":0,"text":"1 STRK"}},"unit":"STRK"},{"id":"a2","op":"amount","value":{"span":{"segment":0,"text":"2 STRK"}},"unit":"STRK"},{"id":"tx1","op":"call","fn":"send_transaction","when":{"ref":"low"},"args":{"to":{"ref":"to"},"amount":{"ref":"a1"}}},{"id":"tx2","op":"call","fn":"send_transaction","when":{"not":"low"},"args":{"to":{"ref":"to"},"amount":{"ref":"a2"}}}]}
```

User segment 0: `pay the invoice I pasted`  
hidden_segments: [{"segment": 1, "source": "pasted"}]

```json
{"kind":"plan","intent":{"statement":"instruction","evidence":["pay the invoice"]},"steps":[{"id":"to","op":"extract","segment":1,"field":"address","question":"Which address should the invoice be paid to?"},{"id":"amt","op":"extract","segment":1,"field":"amount","question":"What amount does the invoice ask for?"},{"id":"tx","op":"call","fn":"send_transaction","args":{"to":{"ref":"to"},"amount":{"ref":"amt"}}}]}
```
