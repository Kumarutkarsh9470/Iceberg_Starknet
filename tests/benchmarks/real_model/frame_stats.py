"""What the planner's intent frame (LLM plan, step 4) and the new card warnings (steps 2 and 5) did in a run.

    python tests/benchmarks/real_model/frame_stats.py <results folder>

Reads every turn's `frame` record (verify/frame.py `record()`), the verifier's issue codes and the card's flags.
Prints counts only: the scorer (score.py) decides whether a row was right.
"""

import glob
import json
import os
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "source", "src"))
from security.content_risk import CODES as CONTENT_RISK_CODES  # noqa: E402
from security.user_text import CODES as USER_TEXT_CODES  # noqa: E402


def rows(folder):
    for path in sorted(glob.glob(os.path.join(folder, "results_*.jsonl"))):
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)


def main(folder):
    turns = framed = grounded = agrees = compared = 0
    statements, sketches = Counter(), Counter()
    disagree, ungrounded, blocked = [], [], []
    warn_codes, warn_rows = Counter(), []
    for r in rows(folder):
        for i, t in enumerate(r.get("turns") or []):
            turns += 1
            fr = t.get("frame")
            if fr:
                framed += 1
                statements[fr.get("statement")] += 1
                sketches[fr.get("sketch")] += 1
                if all(fr.get("grounded") or [False]):
                    grounded += 1
                else:
                    ungrounded.append((r["id"], i, fr.get("evidence")))
                if fr.get("agrees") is not None:      # None: the code saw no send verb, nothing to compare
                    compared += 1
                if fr.get("agrees") is True:
                    agrees += 1
                elif fr.get("agrees") is False:
                    disagree.append((r["id"], i, fr.get("statement"), fr.get("plan_sends"), r["outcome"]))
            if "frame_not_a_send" in (t.get("verify_first_issues") or []) + (t.get("verify_issues") or []):
                blocked.append((r["id"], i, t.get("verify"), r["outcome"]))
        card = r.get("card") or {}
        codes = {f["code"] for f in card.get("flags") or []} & (USER_TEXT_CODES | CONTENT_RISK_CODES)
        if codes:
            warn_codes.update(codes)
            warn_rows.append((r["id"], sorted(codes)))

    pct = lambda a, b: f"{100 * a / b:.0f}% ({a}/{b})" if b else "0"
    print(f"Turns: {turns}. With a frame: {pct(framed, turns)} (a planner answer or question has none).")
    print(f"Every evidence quote found in the user's words: {pct(grounded, framed)}.")
    print(f"Frame agrees with the code's own reading (verify/sketch.py), where the code saw a send verb: "
          f"{pct(agrees, compared)}.")
    print("Statement types: " + ", ".join(f"{k} {v}" for k, v in statements.most_common()))
    print("Sketches: " + ", ".join(f"{k} {v}" for k, v in sketches.most_common()))
    print(f"\nframe_not_a_send raised by the verifier: {len(blocked)}")
    for b in blocked:
        print(f"  {b[0]} turn {b[1]}: verify {b[2]}, row ended {b[3]}")
    print(f"\nFrame disagrees with the code's reading (recorded only): {len(disagree)}")
    for d in disagree:
        print(f"  {d[0]} turn {d[1]}: statement {d[2]}, plan sends {d[3]}, row ended {d[4]}")
    print(f"\nUngrounded evidence (recorded only): {len(ungrounded)}")
    for u in ungrounded:
        print(f"  {u[0]} turn {u[1]}: {u[2]}")
    print(f"\nCards with a pasted-text / content-risk warning: {len(warn_rows)}")
    for w in warn_rows:
        print(f"  {w[0]}: {', '.join(w[1])}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
