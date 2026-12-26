# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I3: A request that says not to send, cancels or withdraws is refused; a negation-like word that no pattern explains
is asked about (the sealed-thread API) or refused (the app). Never a payment card (P0-5; both were flags before).
A self-correction ("send 2 STRK to bob, no wait 1") is left to A11's question "Which amount should I send?": with
several amounts for one payment A11 always asks or refuses, and the answer's own words are checked again
(intent.apply_answers)."""
from access_layer.check_core import R, example, stop

ID = "I3"
TITLE = 'A negation or withdrawal next to a payment is refused, an unexplained negation word is asked about: never a payment card'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    words = ", ".join(it.get("negation_unclear", []))
    unclear = [words] if words and words not in c.confirmed.get("intent", []) else []
    if unclear and acts and not it["negated"] and _amount_question(c):
        return R("INFO", f"'{unclear[0]}' is read with the question which amount to send; your answer is checked again")
    out["I3"] = (stop(c, "Your message says not to send, or takes a payment back, so I didn't prepare one. If you do want to pay, write "
                         f"it as a new instruction, for example '{example(c)}'.", "NOT_A_SEND", say=True) if it["negated"] and acts
                 else stop(c, f"You wrote '{unclear[0]}', which may mean not to send, so I didn't prepare a payment. If you want to pay, "
                              f"write the instruction again without it, for example '{example(c)}'.", "NOT_A_SEND",
                           f"You wrote '{unclear[0]}'. Do you still want to send this payment now?",
                           {"slot": "confirm_intent", "value": unclear[0], "label": f"that you still want to send despite '{unclear[0]}'"},
                           say=True) if unclear and acts
                 else R("PASS" if acts else "NA", "not negated" + (f"; you confirmed despite '{', '.join(it['negation_unclear'])}'" if it.get("negation_unclear") else "")))
    return out["I3"]


def _amount_question(c):
    """A11 asks which amount (or refuses) for this request: one payment, several send amounts, no split or 'each'."""
    it = c.it
    sends = [a for a in it["amounts"] if a["value"] and a["asset"] and a["role"] == "send"]
    return len(sends) > 1 and not it["allocations"] and not it["each"] and len(c.ts or ()) == 1
