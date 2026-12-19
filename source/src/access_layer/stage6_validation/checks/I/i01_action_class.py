# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I1: A verb this feature does not offer is refused, never turned into a payment card (P0-5; it was a flag before)."""
from access_layer.check_core import R, example, stop

ID = "I1"
TITLE = 'A verb this feature does not offer is refused: it never becomes a payment card'
DEPENDS = ()
READS = ()


def check(c, results):
    it, p = c.it, c.p
    out = {}
    acts = p["kind"] == "transfer"
    verb = it["action"].split(":")[1] if it["action"].startswith("unsupported") else ""
    out["I1"] = (stop(c, f"Your message asks to {verb}, which I can't do here, so I didn't prepare a payment. If you want to send a "
                         f"payment, write only that, for example '{example(c)}'.", "UNSUPPORTED_ACTION", say=True)
                 if verb and acts
                 else R("PASS", "unsupported request refused by the planner") if it["action"].startswith("unsupported") else R("PASS", f"class '{it['action']}'"))
    return out["I1"]
