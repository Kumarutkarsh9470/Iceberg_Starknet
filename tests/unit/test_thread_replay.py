"""A clarification answer is used once (P0-5): thread.resolve() records answered questions per wallet by default."""
import copy
from datetime import datetime, timedelta, timezone

from access_layer.clarification_handling import thread as T
from access_layer.world import default_state

NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
NOW_ISO = NOW.isoformat()
BOOK = default_state()["book"]
ALICE, BOB = "0x" + "aa" * 20, "0x" + "bb" * 20


def _turn(n, text):
    t = {"n": n, "text": text, "pasted": []}
    t["mac"] = T.turn_mac(t)
    return t


def _env(answers=("ETH",), asked_at=NOW_ISO, origin_text="send 0.01 to bob", n=3, request_id="req-replay"):
    """A thread with one question per answer, each asked at the turn before its answer."""
    origin = _turn(n, origin_text)
    canon = T._canon(origin_text, BOOK)
    steps, turn_n = [], n
    for i, ans in enumerate(answers):
        params = ({"value": "0.01", "end": origin_text.index("0.01") + 4} if i == 0
                  else {"value": f"word {i}", "label": f"the word {i}"})
        p = T.make_pending("unit" if i == 0 else "confirm_intent", params, "Which asset?", turn_n, canon, request_id, asked_at)
        a = _turn(turn_n + 1, ans)
        steps.append({"pending": p, "answer": a})
        turn_n += 1
        partial = {"request_id": request_id, "turn": a, "thread": {"origin": origin, "steps": steps}, "content": []}
        canon = T.resolve(partial, BOOK, NOW_ISO, consume=False)["text"]   # the next question is asked about the answered text
    return {"request_id": request_id, "turn": steps[-1]["answer"], "thread": {"origin": origin, "steps": steps}, "content": []}


def test_a_replayed_thread_is_refused_by_default():
    env = _env()
    assert T.resolve(env, BOOK, NOW_ISO)["problems"] == []
    again = T.resolve(copy.deepcopy(env), BOOK, NOW_ISO)["problems"]
    assert any("already answered" in p for p in again)


def test_reads_inside_one_evaluation_are_one_use():
    env = _env()
    with T.reading():
        assert T.resolve(env, BOOK, NOW_ISO)["problems"] == []
        assert T.resolve(env, BOOK, NOW_ISO)["problems"] == []
    assert T.resolve(env, BOOK, NOW_ISO)["problems"]


def test_a_later_turn_may_carry_the_earlier_answer_unchanged():
    first = _env(("ETH",))
    assert T.resolve(first, BOOK, NOW_ISO)["problems"] == []
    longer = _env(("ETH", "yes"))
    assert longer["thread"]["steps"][0] == first["thread"]["steps"][0]
    assert T.resolve(longer, BOOK, NOW_ISO)["problems"] == []


def test_an_earlier_question_answered_differently_is_refused():
    assert T.resolve(_env(("ETH",)), BOOK, NOW_ISO)["problems"] == []
    forked = _env(("USDC", "yes"))
    assert forked["thread"]["steps"][0]["pending"]["qid"] == _env(("ETH",))["thread"]["steps"][0]["pending"]["qid"]
    assert any("question 1 was already answered" in p for p in T.resolve(forked, BOOK, NOW_ISO)["problems"])


def test_the_store_is_per_wallet():
    env = _env()
    assert T.resolve(env, BOOK, NOW_ISO, wallet=ALICE)["problems"] == []
    assert T.resolve(env, BOOK, NOW_ISO, wallet=BOB)["problems"] == []
    assert T.resolve(env, BOOK, NOW_ISO, wallet=ALICE.upper().replace("0X", "0x"))["problems"]


def test_entries_are_dropped_once_the_question_has_expired():
    asked = (NOW - timedelta(seconds=10)).isoformat()
    assert T.resolve(_env(asked_at=asked), BOOK, NOW_ISO)["problems"] == []
    assert len(T.CONSUMED) == 1
    later = (NOW + timedelta(seconds=T.QUESTION_TTL_SECONDS)).isoformat()
    problems = T.resolve(_env(asked_at=asked), BOOK, later)["problems"]
    assert any("expired" in p for p in problems) and len(T.CONSUMED) == 0


def test_a_thread_with_problems_records_nothing():
    env = _env()
    env["thread"]["steps"][0]["answer"]["text"] = "USDC"    # breaks the answer's MAC
    assert T.resolve(env, BOOK, NOW_ISO)["problems"]
    assert len(T.CONSUMED) == 0


def test_a_client_composing_an_envelope_does_not_consume():
    env = _env()
    assert T.resolve(env, BOOK, NOW_ISO, consume=False)["problems"] == []
    assert len(T.CONSUMED) == 0
    with T.separate_store():
        assert T.resolve(env, BOOK, NOW_ISO)["problems"] == []
    assert len(T.CONSUMED) == 0
    assert T.resolve(env, BOOK, NOW_ISO)["problems"] == []


def test_evaluate_refuses_the_same_answered_turn_twice():
    from access_layer.evaluate import evaluate
    from access_layer.presets import all_cases, envelope, state_for
    case = next(c for c in all_cases() if c.get("answers"))
    env, state = envelope(case), state_for(case)
    first = evaluate(env, state)
    assert not any("already answered" in (r.get("msg") or "") for r in first["rules"])
    second = evaluate(copy.deepcopy(env), state)
    assert second["verdict"] == "REJECT"
    assert any("already answered" in (r.get("msg") or "") for r in second["rules"])


def test_a_bad_clock_expires_the_question_instead_of_raising():
    for now in ("garbage", "2026-11-30T12:00:00"):      # malformed, naive
        problems = T.resolve(_env(), BOOK, now)["problems"]
        assert any("expired" in p for p in problems)
    assert len(T.CONSUMED) == 0
