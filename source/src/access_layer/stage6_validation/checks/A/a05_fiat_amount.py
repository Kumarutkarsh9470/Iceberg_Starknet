# TUNABLE PARAMETERS
# (none: every threshold this check reads comes from the session policy or the intent reader)

"""A5: Fiat amounts are asked: no stablecoin is held on Starknet here and there is no price oracle."""
from access_layer.check_core import R
from access_layer.helpers import _fiat_start

ID = "A5"
TITLE = "Fiat amounts are asked: no token is priced in dollars here"
DEPENDS = ()
READS = ()


def check(c, results):
    it = c.it
    out = {}
    fiat = [a for a in it["amounts"] if a["fiat"]]
    out["A5"] = R("CLARIFY", f"'{fiat[0]['raw']}' is a {fiat[0]['fiat']} amount; there is no price oracle in this feature", "FIAT_AMOUNT",
                  f"How much of which token? I don't convert {fiat[0]['fiat']} amounts.",
                  ask={"slot": "exact_amount", "span": [_fiat_start(c.request_text, fiat[0]), fiat[0]["raw_end"]], "keep_unit": False}) if fiat else R("NA", "no fiat amount")
    return out["A5"]
