# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I2: A question, how-to, hypothetical or quoted speech never becomes a payment card: it is refused (P0-5; it was a
flag before)."""
from access_layer.check_core import R, example, stop

ID = "I2"
TITLE = 'A question, how-to, hypothetical or quoted speech is refused: it never becomes a payment card'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    out["I2"] = (stop(c, f"Your message reads as a question or quoted words, not as an instruction to pay, so I didn't prepare a payment. "
                         f"If you want to send it, write it as an instruction, for example '{example(c)}'.", "NOT_A_SEND", say=True)
                 if it["action"] == "read" and acts
                 else R("PASS", "not a question") if acts else R("NA", "no transfer proposed"))
    return out["I2"]
