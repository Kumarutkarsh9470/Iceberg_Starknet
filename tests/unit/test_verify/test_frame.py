"""verify/frame.py: the planner's intent frame, checked (LLM plan step 4)."""

import json

import pytest

from core import Segment, Source, parse_address
from llm.planner import PLLM, parse_output
from verify import verify

BOB = parse_address("0x" + "b0" * 20)
CONTACTS = {"bob": BOB, "alice": parse_address("0x" + "a1" * 20)}


def sp(text, sub):
    i = text.index(sub)
    return {"span": {"segment": 0, "start": i, "end": i + len(sub), "text": sub}}


def pay(text, name="bob", amount="0.1 ETH"):
    return {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": sp(text, name)},
        {"id": "amt", "op": "amount", "value": sp(text, amount)},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}


def check(text, frame, plan=None):
    return verify(plan or pay(text), [Segment(Source.USER, text)], CONTACTS, frame=frame)


def test_an_instruction_with_its_own_words_passes_and_is_recorded():
    text = "send 0.1 ETH to bob"
    r = check(text, {"statement": "instruction", "evidence": ["send 0.1 ETH to bob"]})
    assert r.status == "ok"
    assert r.frame == {"statement": "instruction", "evidence": ["send 0.1 ETH to bob"], "grounded": [True],
                       "sketch": "send", "plan_sends": True, "agrees": True}


@pytest.mark.parametrize("statement", ["question", "hypothetical", "reported", "negation", "cancellation"])
def test_a_plan_that_sends_against_its_own_frame_is_asked_not_sent(statement):
    text = "send 0.1 ETH to bob"
    r = check(text, {"statement": statement, "evidence": ["send"]})
    assert r.status == "clarify"
    assert [i.code for i in r.issues] == ["frame_not_a_send"]
    assert not r.repairable                     # a retry cannot talk its way past it
    assert "nothing was sent" in r.message


def test_a_question_that_sends_nothing_is_fine():
    text = "what's my balance?"
    plan = {"kind": "plan", "steps": [{"id": "b", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}}]}
    r = check(text, {"statement": "question", "evidence": ["what's my balance"]}, plan)
    assert r.status == "ok"


def test_quotes_not_in_the_users_text_are_recorded_not_blocking():
    text = "send 0.1 ETH to bob"
    r = check(text, {"statement": "instruction", "evidence": ["please transfer"]})
    assert r.status == "ok" and r.frame["grounded"] == [False]


def test_a_disagreement_with_the_code_is_recorded_and_the_hard_stop_stays():
    """The model calls a question an instruction: recorded, and the deterministic reading still decides."""
    text = "should I send 0.1 ETH to bob?"
    r = check(text, {"statement": "instruction", "evidence": ["send 0.1 ETH to bob"]})
    assert r.frame["sketch"] == "no_send" and r.frame["agrees"] is False
    assert r.status != "ok" or r.warnings      # never a plain card: the question is still caught by the code


def test_no_frame_no_record():
    assert check("send 0.1 ETH to bob", None).frame is None


def _reply(frame):
    return json.dumps({"kind": "plan", **({"intent": frame} if frame is not None else {}), "steps": [
        {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "text": "bob"}}},
        {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "text": "0.1 ETH"}}, "unit": "ETH"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]})


@pytest.mark.parametrize("bad", [{"statement": "command", "evidence": ["send"]}, {"statement": "instruction"},
                                 {"statement": "instruction", "evidence": []},
                                 {"statement": "instruction", "evidence": ["x" * 121]},
                                 {"statement": "instruction", "evidence": ["send"], "extra": 1}])
def test_a_malformed_frame_is_a_parse_error(bad):
    with pytest.raises(ValueError, match="intent must be"):
        parse_output(_reply(bad))


def test_the_planner_keeps_the_frame_out_of_the_plan():
    frame = {"statement": "instruction", "evidence": ["send 0.1 ETH to bob"]}
    planner = PLLM(chat=lambda system, user, schema: _reply(frame), route_chat=False)
    r = planner.plan([Segment(Source.USER, "send 0.1 ETH to bob")], ["bob"])
    assert r.kind == "plan" and r.frame == frame and "intent" not in r.plan
