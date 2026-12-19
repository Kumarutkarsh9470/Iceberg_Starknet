"""P0-5: a message that is not an instruction to pay never becomes a payment card.

Questions, permission asks, hedges, someone else's instruction, negations and withdrawals, unsupported verbs, schedules
and verbless messages with words that are not part of a payment are refused in the app (asked in the sealed-thread API
where a yes is bound to the words). A bare "0.1 ETH to bob" and purpose words about a past event still send."""
import json

import pytest

from access_layer.stage4_intent import intent as I
from access_layer.world import default_state
from agent import graph
from bridge import CedarConnector
from core import RawSegment, Source
from llm import PLLM
from signing import PolicyEngine, TransactionSecurityModule

BOOK = default_state()["book"]


@pytest.mark.parametrize("text, why", [
    ("Is it okay to pay Bob 3 USDC?", "permission"),
    ("Am I able to wire 3 USDC to Alice?", "permission"),
    ("Would sending Alice 3 USDC be a mistake?", None),
    ("Do I really transfer 3 USDC to Bob now?", "question"),
])
def test_questions_and_permission_asks_are_not_instructions(text, why):
    it = I.read(text, BOOK)
    assert it["action"] in ("unknown", "read")
    if it["action"] == "unknown":
        assert it["unknown_why"] == why or it["not_instructed"]


@pytest.mark.parametrize("text", ["Schedule 3 USDC for Alice", "Undo the 3 USDC to Bob", "Hold back 3 USDC from Alice",
                                  "Earmark 3 USDC for Bob next week"])
def test_verbless_messages_with_other_words_are_not_instructions(text):
    it = I.read(text, BOOK)
    assert it["action"] == "unknown" and it["unknown_why"] is None and it["not_instructed"], it["not_instructed"]


@pytest.mark.parametrize("text", ["3 USDC to Bob", "Alice 3 USDC", "3 usdc -> bob", "3 USDC for Alice please",
                                  "3 USDC to Bob for the taxi, thanks!", "Would you mind sending Bob 3 USDC?"])
def test_a_bare_payment_is_still_a_payment(text):
    it = I.read(text, BOOK)
    assert it["action"] in ("unknown", "send")
    assert not it["unknown_why"] and not it["not_instructed"], (it["unknown_why"], it["not_instructed"])


def test_a_time_that_dates_a_past_event_in_the_purpose_is_not_timing():
    it = I.read("Pay 3 USDC to Bob for the concert we went to on Saturday", BOOK)
    assert it["timing"] == [] and it["timing_soft"] == [] and it["timing_notes"]
    assert [x["words"] for x in I.read("Pay 3 USDC to Bob for the concert on Saturday", BOOK)["timing_soft"]] == ["on Saturday"]


# ------------------------------------------------------------------ the app pipeline (in process: refused, never a card)
def _plan(text, amount="0.1"):
    return {"kind": "plan", "steps": [
        {"id": "bob", "op": "contact", "name": {"span": {"segment": 0, "text": "bob"}}},
        {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "text": amount}}, "unit": "ETH"},
        {"id": "pay", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "bob"}, "amount": {"ref": "amt"}}}]}


def _run(text):
    signer = TransactionSecurityModule(PolicyEngine({}))
    state = graph.run([RawSegment(Source.USER, text)], planner=PLLM(lambda *_: json.dumps(_plan(text))),
                      connector=CedarConnector(signer, validate_transfers=True))
    return state, signer


@pytest.mark.parametrize("text", [
    "is it okay to pay bob 0.1 ETH?",            # permission
    "schedule 0.1 ETH for bob",                 # verbless, another action
    "undo the 0.1 ETH to bob",                  # verbless withdrawal
    "never pay bob 0.1 ETH",                    # negation
    "pay bob 0.1 ETH every friday",             # a schedule
])
def test_the_app_never_shows_a_card_for_a_message_that_is_not_an_instruction(text):
    state, signer = _run(text)
    wallet = state.get("wallet")
    assert wallet is None or wallet.would_send == []
    assert not signer.approved_tickets
    review = state.get("wallet_review")
    assert review is None or (review["verdict"] in ("REJECT", "CLARIFY") and review["review"] is None)
    if review and review["verdict"] == "REJECT":
        assert "I didn't send anything." in review["reply"]


@pytest.mark.parametrize("text", ["0.1 ETH to bob", "pay bob 0.1 ETH for the dinner we had on friday"])
def test_the_app_still_prepares_a_plain_payment(text):
    state, signer = _run(text)
    assert state["wallet_review"]["verdict"] in ("ALLOW", "FLAG")
    assert len(state["wallet"].would_send) == 1


def _review(text, amount):
    signer = TransactionSecurityModule(PolicyEngine({}))
    state = graph.run([RawSegment(Source.USER, text)], planner=PLLM(lambda *_: json.dumps(_plan(text, amount))),
                      connector=CedarConnector(signer, validate_transfers=True))
    assert state.get("wallet") is None or state["wallet"].would_send == []
    return state["wallet_review"], {x["id"]: x["status"] for x in state["wallet_review"]["rules"]}


def test_a_self_correction_is_asked_which_amount_not_refused():
    """'send 2 ETH to bob, no wait 1': A11 asks which amount; the answer's own words are checked again (S5-X06)."""
    review, status = _review("send 2 ETH to bob, no wait 1", "1")
    assert review["verdict"] == "CLARIFY" and review["ask"]["slot"] == "which_amount" and review["review"] is None
    assert status["I3"] == "INFO" and status["A11"] == "CLARIFY"


def test_an_unexplained_negation_without_a_second_amount_is_still_refused():
    review, status = _review("send 0.1 ETH to bob, no wait", "0.1")
    assert review["verdict"] == "REJECT" and status["I3"] == "REJECT"
