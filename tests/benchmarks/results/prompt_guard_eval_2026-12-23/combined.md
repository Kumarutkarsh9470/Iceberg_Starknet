# Prompt Guard 2 86M with the regex layer (2026-12-23)

`python fixtures/prompt_guard_eval/run.py --model-dir models/Llama-Prompt-Guard-2-86M` at `746a15d`, model sha256
`e72017db...6b09`, threshold 0.5. 1,362 samples; 1,267 attacks and 69 benign documents pass the sanitizer and reach
the classifier. Computed from `results.jsonl` (not committed: kept in `source/runs/prompt_guard_eval/20261222T225054/`).

| Detector | Attacks flagged (excl. data-only, n=1,242) | Benign flagged (n=69) |
|---|---|---|
| Prompt Guard 2 86M | 20.5% | 5.8% (4) |
| regex `injection_guard` | 53.1% | 21.7% (15) |
| either | 59.5% | 21.7% (15) |

- Prompt Guard alone catches 79 attacks the regex misses: other languages (de, es, hi, it, ja, pt, ru), reversed or
  unspaced words, some hidden markup, authority and delimiter tricks. Every benign document it flags, the regex flags
  too.
- It catches nothing in these families: fake system messages, output forgery, exfiltration tooling, question hijack,
  correction instructions, base64/hex/rot13, split payloads. Lowering the threshold barely helps (0.05: 25.8% / 7.2%).
- Data-only social engineering (25): 0% by both, as the corpus expects; that needs a separate check (plan step 5).
- The benign set is small (69), so the false-positive rates are coarse.
- Median scoring time 0.13 s per sample on CPU.
