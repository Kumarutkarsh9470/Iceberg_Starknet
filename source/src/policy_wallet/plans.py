"""Code-built plans for exact wallet requests in the user's own words (no model involved).

    "freeze my wallet"                                                     -> freeze_wallet
    "what are my wallet limits?"                                           -> get_wallet_limits

Imports only `core`, so the planner can use it without import cycles.
"""

import re
from collections.abc import Sequence

from core import Segment, Source

_FREEZE = re.compile(r"(?:please\s+)?(?:emergency\s+)?(?:freeze|lock)\s+(?:my\s+)?(?:policy\s*)?(?:wallet|account)"
                     r"(?:\s+now)?[.!]*", re.I | re.A)
_LIMITS = re.compile(r"(?:please\s+)?(?:(?:what\s+are|show(?:\s+me)?|check|get)\s+)?(?:my\s+)?(?:wallet\s+)?"
                     r"(?:spending\s+)?limits\??", re.I | re.A)


def policy_plan(segments: Sequence[Segment]) -> dict | None:
    """A plan for an exact wallet request in the ONLY user segment, or None."""
    user = [(i, s.text) for i, s in enumerate(segments) if s.source is Source.USER]
    if len(user) != 1:
        return None
    text = user[0][1].strip()
    if _FREEZE.fullmatch(text):
        return {"kind": "plan", "steps": [{"id": "freeze", "op": "call", "fn": "freeze_wallet", "args": {}}]}
    if _LIMITS.fullmatch(text):
        return {"kind": "plan", "steps": [{"id": "limits", "op": "call", "fn": "get_wallet_limits", "args": {}}]}
    return None


def fee_branch_review(plan: dict, sid: str) -> tuple[list[Segment], dict]:
    """Give the normal transfer checks the selected, already-grounded branch and its original literals."""
    steps = {step["id"]: step for step in plan["steps"]}
    selected = steps[sid]
    amount = steps[selected["args"]["amount"]["ref"]]
    to = steps[selected["args"]["to"]["ref"]]
    field = "value" if to["op"] == "address" else "name"
    amount_text, to_text = amount["value"]["span"]["text"], to[field]["span"]["text"]
    request = f"send {amount_text} to {to_text}"
    to_start = len(request) - len(to_text)
    return [Segment(Source.USER, request)], {"kind": "plan", "steps": [
        {**amount, "value": {"span": {"segment": 0, "start": 5, "end": 5 + len(amount_text), "text": amount_text}}},
        {**to, field: {"span": {"segment": 0, "start": to_start, "end": len(request), "text": to_text}}},
        {key: value for key, value in selected.items() if key != "when"},
    ]}
