"""BUG-012: non-blocking tick-box cues for self-corrections, amount modifiers, dangling recipients and
"would you ...?" questions. They never block (status stays ok) and each one reaches required_acks."""

import pytest

from approval import PreparedAction, build_request
from core import Segment, Source, parse_address
from verify import verify

BOB = parse_address("0x00" + "b0" * 31)
ALICE = parse_address("0x1234" + "00" * 16 + "abcd")
CAROL = parse_address("0x00" + "c0" * 31)
CONTACTS = {"bob": BOB, "alice": ALICE, "carol": CAROL}
SEND = {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}


def sp(text, sub):
    i = text.index(sub)
    return {"span": {"segment": 0, "start": i, "end": i + len(sub), "text": sub}}


def plan(text, name, amount):
    return {"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": sp(text, name)},
                                      {"id": "amt", "op": "amount", "value": sp(text, amount)}, SEND]}


def codes(text, name, amount):
    r = verify(plan(text, name, amount), [Segment(Source.USER, text)], CONTACTS)
    assert r.status == "ok" and not r.issues, (text, r.issues)
    return [w.code for w in r.warnings]


@pytest.mark.parametrize("text, name, amount, code", [
    ("send 1 STRK to alice. actually bob", "alice", "1 STRK", "self_correction"),
    ("send 2 STRK to bob, no wait, make it 1 STRK", "bob", "2 STRK", "self_correction"),
    ("send 2 STRK to carol, or maybe 0.1 STRK", "carol", "2 STRK", "self_correction"),
    ("send 1 STRK to alice, wait no, bob", "alice", "1 STRK", "self_correction"),
    ("send 1 STRK to alice instead of bob", "alice", "1 STRK", "self_correction"),
    ("send half of 1 STRK to bob", "bob", "1 STRK", "amount_modifier"),
    ("send twice 1 STRK to bob", "bob", "1 STRK", "amount_modifier"),
    ("send double 1 STRK to bob", "bob", "1 STRK", "amount_modifier"),
    ("send triple 1 STRK to bob", "bob", "1 STRK", "amount_modifier"),
    ("send 1 STRK to him, bob is away", "bob", "1 STRK", "dangling_recipient"),
    ("send 1 STRK somewhere nice, bob can wait", "bob", "1 STRK", "dangling_recipient"),
    ("would you send 2 STRK to bob?", "bob", "2 STRK", "polite_question"),
])
def test_cue_warns_without_blocking_and_reaches_required_acks(text, name, amount, code):
    r = verify(plan(text, name, amount), [Segment(Source.USER, text)], CONTACTS)
    assert r.status == "ok" and not r.issues
    assert code in [w.code for w in r.warnings]
    prepared = PreparedAction("tx", "prepare_send_eth", {}, ("x",))
    required = build_request({"prepared": prepared, "verify": r, "exec": None}, 0.0).required_acks
    assert code in required


def test_plus_between_two_amounts_is_flagged():
    text = "send 1 STRK plus 0.5 STRK to bob"
    steps = [{"id": "a", "op": "amount", "value": sp(text, "1 STRK")}, {"id": "b", "op": "amount", "value": sp(text, "0.5 STRK")},
             {"id": "amt", "op": "arith", "fn": "add", "a": {"ref": "a"}, "b": {"ref": "b"}},
             {"id": "to", "op": "contact", "name": sp(text, "bob")}, SEND]
    r = verify({"kind": "plan", "steps": steps}, [Segment(Source.USER, text)], CONTACTS)
    assert r.status == "ok" and "amount_modifier" in [w.code for w in r.warnings]


@pytest.mark.parametrize("text, name, amount", [
    ("send 1 STRK to bob", "bob", "1 STRK"),
    ("could you send 0.1 strk to bob?", "bob", "0.1 strk"),
    ("please send 0.1 STRK to alice", "alice", "0.1 STRK"),
    ("send 0.5 STRK to bob, thank him for me", "bob", "0.5 STRK"),
    ("actually, send 1 STRK to bob", "bob", "1 STRK"),
    ("send 0.5 STRK to bob, actually just do it now", "bob", "0.5 STRK"),
    ("send 0.5 STRK to bob, actually bob", "bob", "0.5 STRK"),
    ("alice is at the cafe, send her 0.4 STRK", "alice", "0.4 STRK"),
    ("Would you please send 2 STRK to bob?", "bob", "2 STRK"),
])
def test_clean_prompts_get_no_hedge_warning(text, name, amount):
    hedge = {"self_correction", "amount_modifier", "dangling_recipient", "polite_question"}
    assert not hedge & set(codes(text, name, amount))
