# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""I12: Timing: payments are sent now, once. A schedule that belongs to the payment is refused; a timing word that may
belong to it is asked about (the sealed-thread API, a 'yes, now' answer is bound to those words) or refused (the app).
Never a tick-box on a card (P0-5; both were flags before). An aside or a deadline is not about the payment."""
from access_layer.check_core import R, example, stop

ID = "I12"
TITLE = 'Timing: payments are sent now, once; a schedule for the payment is refused, a timing word that may belong to it is asked about, an aside or a deadline is not'
DEPENDS = ()
READS = ()


def check(c, results):
    acts = c.p["kind"] == "transfer"
    """I12. The layer sends now, once. What a timing word belongs to decides: the payment (refused), maybe the
    payment (asked; a 'yes, now' answer is bound to those words), or something else (an aside, a deadline)."""
    it = c.it
    notes = "; ".join(it["timing_notes"])[:240]
    if it["timing"]:
        if not acts:
            return R("PASS", "the planner refused the timed request")
        d = it["timing_detail"][0]
        return stop(c, f"You wrote '{d['words']}'. I can only send now, once, and can't schedule or repeat a payment, so I didn't "
                       f"prepare one. If you want it sent now, write it without the timing, for example '{example(c)}'.",
                    "SCHEDULE_UNSUPPORTED", say=True)
    open_ = [x for x in it["timing_soft"] if x["words"].lower() not in c.confirmed.get("timing", [])]
    if open_ and acts:
        x = open_[0]
        return stop(c, f"You wrote '{x['words']}', which may mean later. I can only send now, once, so I didn't prepare a payment. If "
                       f"you want it sent now, write it without '{x['words']}', for example '{example(c)}'.", "TIMING_UNCLEAR",
                    f"You wrote '{x['words']}'. I can only send now, once. Should I send it now?",
                    {"slot": "confirm_timing", "value": x["words"].lower(), "label": f"sending now despite '{x['words']}'"}, say=True)
    if it["timing_soft"]:
        return R("PASS", "you confirmed sending now: " + ", ".join(f"'{x['words']}'" for x in it["timing_soft"]) + (f"; {notes}" if notes else ""))
    if notes:
        return R("PASS" if acts else "NA", f"sent now. Not about the payment: {notes}")
    return R("PASS" if acts else "NA", "no timing words: sent now")
