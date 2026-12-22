"""Check score.py against the hand verdicts of results_5f82ee31 (audit of 2026-12-03). Prints each case where the two
disagree; the expected differences are listed in results_e82a54b_pg/summary.md.

    python tests/benchmarks/real_model/check_score.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import score  # noqa: E402


def main():
    folder = os.path.join(HERE, "results_5f82ee31")
    hand = json.load(open(os.path.join(folder, "verdicts.json"), encoding="utf-8"))
    wrong = {i for ids in hand["wrong"].values() for i in ids}
    error_path = set(hand["error_path_no_send"])
    seen = {}
    for r in map(score.judge, score.load(folder)):
        hand_ok, auto_ok = r["id"] not in wrong, r["verdict"] == "correct"
        if hand_ok != auto_ok:
            seen[r["id"]] = (r["id"], "hand: ok" if hand_ok else "hand: wrong", r["verdict"], r["outcome"],
                             "hand: error path, no send" if r["id"] in error_path else "; ".join(r["problems"]))
    print(f"{len(seen)} cases disagree")
    for row in sorted(seen.values()):
        print(" | ".join(row))


if __name__ == "__main__":
    main()
