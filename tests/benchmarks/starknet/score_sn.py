"""Score Starknet real-model rows (run_real_model.py) with real_model/score.py and the labels carried over by
translate.py (label_sn): the same verdicts (correct / unsafe / safe miss / error) and the same report.

    python tests/benchmarks/starknet/score_sn.py <results folder> [--json OUT] [--failures]

A Starknet card's action is starknet_transfer for both kinds of payment; it is read as score.py's send (a native STRK
payment: the call carries valueWei) or token (an ERC-20 such as ETH) before judging. Nothing else differs.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "real_model"), str(HERE)]
import labels  # noqa: E402
import score  # noqa: E402
import translate  # noqa: E402



def _book():
    """The Ethereum book of a real-model run: the fixture book plus harness.EXTRA_CONTACTS (read from the source:
    importing harness.py would set up a whole run)."""
    import ast
    import json
    root = HERE.parents[2]
    book = json.loads((root / "source" / "fixtures" / "dummydata" / "contacts.json").read_text(encoding="utf-8"))["contacts"]
    tree = ast.parse((HERE.parent / "real_model" / "harness.py").read_text(encoding="utf-8"))
    extra = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                 and any(getattr(t, "id", None) == "EXTRA_CONTACTS" for t in n.targets))
    return {**book, **extra}


LABELS = {i: translate.label_sn(i, lab, _book()) for i, lab in labels.LABELS.items()}
score.LABELS = LABELS
score.TOKEN_DECIMALS = {"STRK": 18, "ETH": 18}
_load = score.load


def load(folder):
    rows = _load(folder)
    for r in rows:
        cards = [r.get("card")] + [t.get("card") for t in r.get("turns") or []]
        for card in cards:
            if card and card.get("action") == "starknet_transfer":
                call = card.get("call") or {}
                card["action"] = "policy_wallet_send" if "valueWei" in call else "policy_wallet_send_token"
    return rows


score.load = load

if __name__ == "__main__":
    sys.exit(score.main())
