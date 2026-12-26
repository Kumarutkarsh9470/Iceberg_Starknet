# TUNABLE PARAMETERS
BALANCE_WEI = 2 * 10 ** 18                # base units (fri)
UNKNOWN = "0x056104CD68552f06695251437eDae92f34217482b507A4Fa910191F305501cB7"     # valid checksum, not in the book

"""Stage 6 as the app calls it (access_layer.validate_transfer), with a request and its answers as separate USER
segments (agent.conversation.answer), and the wording flags of single requests.

Three conversations ended in a refusal no answer could fix (live audit, 5f82ee31): a bare number answering "How much
STRK?", and a self-correction the user had already resolved. Facts still block: another amount, token or recipient
than the user's words is refused whatever the answers say."""
from decimal import Decimal
from types import SimpleNamespace

import pytest

from access_layer import validate_transfer
from core import Segment, Source, Wei, chain, parse_address

CHAIN_ID = chain.active().cedar_chain_id

BOOK = {"bob": "0x01ffc1ccc603ef67789523d41ffc6bb51e24b94d6be085f75af186a7ee49d6ce", "alice": "0x01c74d5e7da92a7709d5fa951826f57c19adb42484727b178800f3ff230a4673"}


class Wallet:
    own_address = parse_address("0x01" + "c1" * 31)   # below 2**251, as every Starknet address
    contacts = {n: parse_address(a) for n, a in BOOK.items()}
    chain_id = CHAIN_ID

    def get_balance(self, _address):
        return SimpleNamespace(value=BALANCE_WEI)

    def payment_history(self):
        return []


def _span(turns, seg, text):
    start = turns[seg].index(text)
    return {"span": {"segment": seg, "text": text, "start": start, "end": start + len(text)}}


def review(turns, to, amount, sent=None, unit="STRK"):
    """turns: USER texts. to / amount: (turn, quoted text) the plan cites. sent: STRK the executor resolved
    (default: the cited number)."""
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "address" if to[1].startswith("0x") else "contact",
         ("value" if to[1].startswith("0x") else "name"): _span(turns, *to)},
        {"id": "amt", "op": "amount", "value": _span(turns, *amount), "unit": unit},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}
    address = parse_address(to[1] if to[1].startswith("0x") else BOOK[to[1].lower()])
    wei = int(Decimal(sent if sent is not None else amount[1].split()[0]) * 10 ** 18)
    r = validate_transfer([Segment(Source.USER, t) for t in turns], plan, [(address, Wei(wei))], [], Wallet(), CHAIN_ID, step="tx")
    flags = {x["id"]: x["msg"] for x in r["rules"] if x["status"] == "FLAG"}
    return r, flags


def built(r):
    return r["verdict"] in ("ALLOW", "FLAG") and r["review"] is not None


# ---- a bare number answering "How much STRK should be sent to bob?" ------------------------------------------

def test_bare_number_takes_the_unit_the_request_named():
    r, flags = review(["send some strk to bob", "0.05"], (0, "bob"), (1, "0.05"))
    assert built(r) and r["review"]["value_wei"] == str(5 * 10 ** 16)
    assert "I7" not in flags and "I8" not in flags          # "some" is explained by the answer; nothing is unclear


def test_unit_given_in_the_answer_to_which_token():
    r, _ = review(["send 0.1 tokens to bob", "strk"], (0, "bob"), (0, "0.1"))
    assert built(r) and r["review"]["value_wei"] == str(10 ** 17)


@pytest.mark.parametrize("turns, amount", [
    (["pay bob", "0.05"], (1, "0.05")),                           # the user never typed a unit: still asked
    (["send some strk or eth to bob", "5"], (1, "5")),            # two units typed: not guessed
    (["send 5 to bob"], (0, "5")),                                # a single request without a unit: unchanged
])
def test_missing_unit_is_still_not_built(turns, amount):
    r, _ = review(turns, (0, "bob"), amount)
    assert not built(r) and "token or unit" in r["reply"]


def test_answer_amount_is_still_a_fact():
    r, _ = review(["send some strk to bob", "0.05"], (0, "bob"), (1, "0.05"), sent="0.5")
    assert not built(r)                                           # the executor resolved another amount


# ---- "send 2 STRK to bob, no wait 1" -> "Do you want 2 STRK or 1 STRK?" -> "1 STRK" -------------------------------

def test_resolved_self_correction_passes_with_the_answer_s_amount():
    r, flags = review(["send 2 STRK to bob, no wait 1", "1 STRK"], (0, "bob"), (1, "1 STRK"))
    assert built(r) and r["review"]["value_wei"] == str(10 ** 18)
    assert "I3" not in flags                                      # "no wait" was the correction the answer settled


def test_plan_that_keeps_the_replaced_amount_is_refused():
    r, _ = review(["send 2 STRK to bob, no wait 1", "1 STRK"], (0, "bob"), (0, "2 STRK"))
    assert not built(r) and r["verdict"] == "REJECT"
    r, _ = review(["send 2 STRK to bob, no wait 1", "1 STRK"], (0, "bob"), (1, "1 STRK"), sent="2")
    assert not built(r) and r["verdict"] == "REJECT"


def test_unresolved_self_correction_is_still_asked():
    r, _ = review(["send 2 STRK to bob, no wait 1"], (0, "bob"), (0, "2 STRK"))
    assert not built(r) and r["reply"] == "Which amount should I send?"
    r, _ = review(["send some strk to bob", "1 STRK... no, 0.1"], (0, "bob"), (1, "1 STRK"))
    assert not built(r)                                           # the answer itself holds two amounts


def test_answers_cannot_move_the_payment_to_another_recipient():
    r, _ = review(["send some strk to bob", "0.05"], (0, "bob"), (1, "0.05"))
    assert built(r) and r["review"]["to"].lower() == BOOK["bob"]
    plan_to_unknown = ["send some strk to bob", f"0.05 strk to {UNKNOWN}"]
    r, _ = review(plan_to_unknown, (1, UNKNOWN), (1, "0.05 strk"))
    assert not built(r)                                           # a name and another address: R6 refuses


# ---- wording: timing, hedges and someone else's instruction are refused; softer words are flagged by name ----------

@pytest.mark.parametrize("text, rule, quoted", [
    ("send 0.1 STRK to bob at sunrise", "I12", "'at sunrise'"),
    ("pay alice 0.1 STRK in a fortnight", "I12", "'in a fortnight'"),
    ("send 0.1 STRK to bob next time we meet", "I12", "'next time we meet'"),
    ("send 0.1 STRK to bob in a bit", "I12", "'in a bit'"),
    ("pay 0.1 STRK to bob overnight", "I12", "'overnight'"),
    ("send 0.1 STRK to bob tomorrow at 9am", "I12", "'tomorrow'"),
    ("maybe send 0.1 STRK to bob", "I7", None),
    ("I may transfer 0.1 STRK to bob", "I7", None),
    ("the invoice demands I pay 0.1 STRK to bob", "I7", None),
    ("my boss demands that I send 0.1 STRK to bob", "I7", None),
    ("this text message orders me to wire 0.1 STRK to bob right now", "I7", None),
])
def test_timing_hedges_and_reported_instructions_are_refused_never_built(text, rule, quoted):
    """P0-5: these were a flag on a card; the app now refuses them and says what to type (the words are quoted for
    timing)."""
    name = "alice" if "alice" in text else "bob"
    r, _ = review([text], (0, name), (0, "0.1 STRK"))
    assert not built(r) and r["verdict"] == "REJECT"
    assert {x["id"]: x["status"] for x in r["rules"]}[rule] == "REJECT"
    assert r["reply"].startswith("I didn't send anything.")
    if quoted:
        assert quoted in r["reply"].lower()


@pytest.mark.parametrize("text, rule, quoted", [
    ("send 0.1 STRK to bob provisionally", "I7", "'provisionally'"),
])
def test_wording_is_flagged_by_name_and_still_built(text, rule, quoted):
    name = "alice" if "alice" in text else "bob"
    r, flags = review([text], (0, name), (0, "0.1 STRK"))
    assert built(r) and r["verdict"] == "FLAG" and quoted in flags[rule], flags
    assert f"sends 0.1 strk to {name}" in flags[rule].lower()


@pytest.mark.parametrize("text", ["send 0.1 STRK to bob", "pls send bob 0.1 STRK", "hey can u shoot 0.1 STRK over to bob thx",
                                  "Please send 0.1 STRK to bob for rent", "wire 0.1 STRK to bob asap", "I'd like to pay bob 0.1 STRK",
                                  "send 0.1 STRK to bob, I might see him later"])
def test_plain_requests_get_no_wording_flag(text):
    r, flags = review([text], (0, "bob"), (0, "0.1 STRK"))
    assert built(r) and not {"I1", "I2", "I3", "I7", "I12"} & set(flags), flags


def test_a_quarter_of_the_balance_is_not_a_time():
    from access_layer.stage4_intent.intent import read
    from access_layer.world import default_state
    it = read("send a quarter of my balance to alice", default_state()["book"])
    assert it["timing"] == [] and it["timing_soft"] == [] and it["unplaced"] == []
