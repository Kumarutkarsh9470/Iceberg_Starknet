"""A planner question about a request that is not a transfer stays the planner's question. The transfer-draft model
read "wrap some strk" and "borrow some strk from aave" as transfers, and the user was asked "How much would you like
to send?" / "Who should receive the transfer? 'aave' is not a saved contact." (real-model run, qwen3.5:4b).

On Starknet there is no intent router any more, so no run is tagged "wrap" or "nft". An exact wrap or swap request is
refused before planning (llm.direct_plans.unavailable_request), and any other question becomes a draft only when the
draft model itself reads the request as one transfer."""
import json

import pytest

from agent import clarification
from agent.conversation import Conversation
from core import RawSegment, Segment, Source
from iceberg_engine import conversation as engine_conv


def _asked(intents, question):
    c = Conversation((None, "", False))
    record = {"pllm": {"kind": "clarify", "message": question, "intents": list(intents),
                       "ask": {"asks_for": ["amount"]}}, "verify": None, "exec": None}
    c.take_question(record)
    return c


def test_the_run_record_intents_are_kept_with_the_question():
    c = _asked(["wrap"], "How much STRK would you like to wrap?")
    assert c.intents == ("wrap",) and c.question


@pytest.mark.parametrize("text", ["wrap 1 strk", "unwrap 0.5 eth", "swap 1 strk for eth"])
def test_a_wrap_or_swap_request_is_refused_before_any_question(text):
    from llm.direct_plans import unavailable_request
    assert unavailable_request([Segment(Source.USER, text)]).startswith("Nothing was done:")


@pytest.mark.parametrize("text, question", [
    ("borrow some strk from aave", "How much STRK would you like to borrow from Aave?"),
    ("send my nft to bob", "Which NFT should I send?"),
])
def test_no_transfer_draft_when_the_draft_model_reads_no_transfer(text, question):
    c = _asked([], question)
    c.original = [RawSegment(Source.USER, text)]
    said = json.dumps({"intent": "new_request", "action": "", "changes": []})
    assert clarification.draft_from_request(c, text, {}, lambda *_: said, ask=c.ask, question=c.question) is False
    assert c.question.startswith(question) and not c.transfer


def test_a_payment_question_still_becomes_a_draft(monkeypatch):
    called = []
    monkeypatch.setattr(clarification, "draft_from_request", lambda *a, **k: called.append(a) or False)
    c = _asked(["eth_payment"], "How much STRK should I send to bob?")
    c.original = [RawSegment(Source.USER, "send some strk to bob")]
    engine_conv._adopt(c, {})
    assert called
