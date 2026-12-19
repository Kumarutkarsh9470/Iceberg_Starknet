# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I3: A request that says not to send, cancels or withdraws is refused; a negation-like word that no pattern explains
is asked about (the sealed-thread API) or refused (the app). Never a payment card (P0-5; both were flags before)."""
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
    out["I3"] = (stop(c, "Your message says not to send, or takes a payment back, so I didn't prepare one. If you do want to pay, write "
                         f"it as a new instruction, for example '{example(c)}'.", "NOT_A_SEND", say=True) if it["negated"] and acts
                 else stop(c, f"You wrote '{unclear[0]}', which may mean not to send, so I didn't prepare a payment. If you want to pay, "
                              f"write the instruction again without it, for example '{example(c)}'.", "NOT_A_SEND",
                           f"You wrote '{unclear[0]}'. Do you still want to send this payment now?",
                           {"slot": "confirm_intent", "value": unclear[0], "label": f"that you still want to send despite '{unclear[0]}'"},
                           say=True) if unclear and acts
                 else R("PASS" if acts else "NA", "not negated" + (f"; you confirmed despite '{', '.join(it['negation_unclear'])}'" if it.get("negation_unclear") else "")))
    return out["I3"]
