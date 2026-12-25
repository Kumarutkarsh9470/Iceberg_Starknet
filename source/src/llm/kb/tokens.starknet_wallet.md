## Tokens (IcebergAccount on Starknet Sepolia)

The wallet holds STRK and ETH. Writes are prepared, not sent: the user approves each one on a card.

### API

| `fn` | `args` | result |
|---|---|---|
| `get_token_balance` | `asset` | the wallet's balance of that token |
| `prepare_send_token` | `asset`, `to`: ref to a `contact` or `address` step, `amount` | the token payment, for approval |

### Rules

1. The token symbol (`asset`) is a span of ETH. A token `amount` is a span of the number alone ("0.5", not "0.5 eth"), with no `amount` step.
2. Send, pay, transfer or give ETH: `prepare_send_token`, never `send_transaction` (that is STRK only). At most one write per plan.
3. Swaps, lending, NFTs, private payments and allowances (approvals) are not available on this wallet: refuse.

### Examples

User segment 0: `pay alice 0.5 eth for lunch`

```json
{"kind":"plan","intent":{"statement":"instruction","evidence":["pay alice 0.5 eth"]},"steps":[{"id":"to","op":"contact","name":{"span":{"segment":0,"text":"alice"}}},{"id":"pay","op":"call","fn":"prepare_send_token","args":{"asset":{"span":{"segment":0,"text":"eth"}},"to":{"ref":"to"},"amount":{"span":{"segment":0,"text":"0.5"}}}}]}
```

User segment 0: `swap 10 strk for eth`

```json
{"kind":"refuse","reason":"Swaps are not available on this wallet."}
```
