"""Audit G-04 (strict JSON Unicode/depth), G-06 (protocol actions: none exist on Starknet, a model reply in one is
refused) and V-10 (validation API screens text before the intent reader)."""

# TUNABLE PARAMETERS
BAD_STRINGS = [r"\ud800", r"؜", r"­", r"\u0085", r"󠄀"]

import json

import pytest

from access_layer.stage0_to_3_ingress.strictjson import StrictJSONError, _scan_depth, loads
from core import Segment, Source
from llm.planner import PLLM


@pytest.mark.parametrize("escaped", BAD_STRINGS)
def test_strict_json_rejects_invisible_and_surrogate_text(escaped):
    with pytest.raises(StrictJSONError):
        loads('{"a": "%s"}' % escaped)


def test_strict_json_rejects_a_raw_lone_surrogate_without_crashing():
    with pytest.raises(StrictJSONError):
        loads('{"a": "\ud800"}')


def test_strict_json_keeps_ordinary_text():
    assert loads('{"a": "caf\\u00e9 0.5 STRK"}') == {"a": "café 0.5 STRK"}


def test_depth_does_not_go_negative_on_stray_closers():
    assert _scan_depth("}}}}" + "[[]]") == 2


@pytest.mark.parametrize("reply", [
    {"kind": "aave", "operation": "SUPPLY", "asset": "ETH", "amount": "1"},
    {"kind": "swap", "mode": "EXACT_INPUT", "sell": "STRK", "buy": "ETH", "sell_ref": "user_tok:0", "buy_ref": "user_tok:1",
     "amount": "1"},
])
def test_a_protocol_action_from_the_model_is_refused(reply):
    """The Starknet account has no protocol actions: a model reply in one of the old forms fails the schema."""
    result = PLLM(lambda s, u, sc: json.dumps(reply)).plan([Segment(Source.USER, "supply 1 eth to aave")], [])
    assert result.kind == "failed" and result.plan is None


@pytest.mark.parametrize("text", ["don\x00't send 1 STRK to Bob", "send 10² fri to bob", "pay bob  1 STRK"])
def test_validation_api_screens_text_before_reading_intent(text):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from validation_suite.api import server
    client = TestClient(server.app)
    ui = {"Authorization": f"Bearer {server.UI_TOKEN}"} if hasattr(server, "UI_TOKEN") else {}
    sid = client.post("/v1/sessions", json={}, headers=ui).json().get("session_id", "s")
    r = client.post(f"/v1/sessions/{sid}/turns", json={"text": text}, headers=ui)
    assert r.status_code == 422 and "screening" in r.text
