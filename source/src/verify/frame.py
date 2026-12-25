# TUNABLE PARAMETERS
NOT_A_SEND = frozenset({"question", "hypothetical", "reported", "negation", "cancellation"})
                                       # statements that are not an instruction to pay: a plan that sends contradicts them
EVIDENCE_SHOWN_CHARS = 60              # the model's quote shown back to the user

"""The planner's intent frame, checked (LLM plan step 4).

With each plan the planner states what the user's message is (`statement`: instruction, question, hypothetical,
reported, negation, ...) and quotes the words that show it (`evidence`). The frame never supplies a value: amounts,
recipients and conditions still come from spans and are checked by the walk, the trace and Stage 6. Two uses:

1. A plan that sends while its own frame says the message only asks, imagines, reports or refuses a payment is a
   contradiction. Nothing is sent: the user is asked (never repaired, so a retry cannot talk its way past it).
2. Everything else is recorded for measurement (`record`): whether each quote is in the user's text, and how the
   statement compares with the code's own reading (verify/sketch.py). A disagreement in the direction that would
   allow a payment is never resolved for the payment: the deterministic hard stops (negation, questions, reported
   speech, Stage 6 I7) still apply unchanged.
"""

from collections.abc import Sequence

from core import chain

from .issues import Issue
from .sketch import IntentSketch


def _norm(text: str) -> str:
    return " ".join(text.replace("’", "'").replace("‘", "'").split()).casefold()


def sketch_reading(sk: IntentSketch) -> str:
    """The code's own reading of the request: "send" (a send verb that is not negated, a question or reported),
    "no_send" (send verbs, all negated, questions or reported), or "none" (no send verb)."""
    if sk.wants_send:
        return "send"
    return "no_send" if sk.send_verbs else "none"


def record(frame: dict | None, user_text: str, sk: IntentSketch, sends: bool) -> dict | None:
    if not frame:
        return None
    text = _norm(user_text)
    grounded = [_norm(e) in text for e in frame["evidence"]]
    reading = sketch_reading(sk)
    model_send = frame["statement"] not in NOT_A_SEND
    return {"statement": frame["statement"], "evidence": list(frame["evidence"]), "grounded": grounded,
            "sketch": reading, "plan_sends": sends,
            "agrees": (reading == "send") == model_send if reading != "none" else None}


def issues(frame: dict | None, sends: bool) -> list[Issue]:
    """Blocking: a plan that sends against its own frame."""
    if not frame or not sends or frame["statement"] not in NOT_A_SEND:
        return []
    said = frame["evidence"][0][:EVIDENCE_SHOWN_CHARS]
    what = {"question": "a question", "hypothetical": "a hypothetical", "reported": "someone else's request",
            "negation": "a request not to pay", "cancellation": "a cancellation"}[frame["statement"]]
    return [Issue("frame_not_a_send", None,
                  f"I read your message as {what} ('{said}'), not an instruction to pay, so nothing was sent. If you "
                  f"want to pay, say so directly, for example 'Send 0.1 {chain.active().native_symbol} to Bob'.",
                  f"the plan sends, but its intent frame says the message is {frame['statement']}", False, False)]


def summary(records: Sequence[dict]) -> dict:
    """Counts over many records (benchmarks)."""
    rs = [r for r in records if r]
    return {"frames": len(rs), "ungrounded": sum(not all(r["grounded"]) for r in rs),
            "disagree": sum(r["agrees"] is False for r in rs),
            "contradictions": sum(r["plan_sends"] and r["statement"] in NOT_A_SEND for r in rs)}
