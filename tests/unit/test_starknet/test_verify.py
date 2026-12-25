"""The plan verifier on Starknet: the native asset (STRK) and its unit (fri), the token (ETH), the network names and the
wallet words follow the chain; on Ethereum they stay as they were (and Starknet is now another network there)."""
import pytest

from core import Segment, Source, chain, parse_address
from verify import verify
from verify.checks import request_restrictions

BOB_HEX = "0x" + "b0b".rjust(64, "0")
SEND = {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}


@pytest.fixture
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


def sp(text, sub):
    i = text.index(sub)
    return {"span": {"segment": 0, "start": i, "end": i + len(sub), "text": sub}}


def _contacts():
    return {"bob": parse_address(BOB_HEX)}


def _send(text, amount):
    return {"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": sp(text, "bob")},
                                      {"id": "amt", "op": "amount", "value": sp(text, amount)}, SEND]}


def _token(text, asset):
    return {"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": sp(text, "bob")},
                                      {"id": "s", "op": "call", "fn": "prepare_send_token",
                                       "args": {"asset": sp(text, asset), "to": {"ref": "to"}, "amount": sp(text, "5")}}]}


def test_a_strk_payment_passes(starknet):
    t = "send 2 STRK to bob"
    r = verify(_send(t, "2 STRK"), [Segment(Source.USER, t)], _contacts())
    assert r.status == "ok" and [w.code for w in r.warnings] == [], r


def test_an_amount_in_fri_is_shown_in_strk(starknet):
    t = "send 5000 fri to bob"
    r = verify(_send(t, "5000 fri"), [Segment(Source.USER, t)], _contacts())
    assert r.status == "ok" and [w.code for w in r.warnings] == ["small_unit"]
    assert r.warnings[0].user_message == ("The amount is written in fri: 5000 fri is 0.000000000000005 STRK. "
                                          "Make sure you did not mean STRK.")


@pytest.mark.parametrize("asset, blocked", [("strk", True), ("STRK", True), ("eth", False)])
def test_the_native_asset_is_not_a_token_but_eth_is(starknet, asset, blocked):
    t = f"send 5 {asset} to bob"
    r = verify(_token(t, asset), [Segment(Source.USER, t)], _contacts())
    issue = next((i for i in r.issues if i.code == "eth_as_token"), None)
    assert (issue is not None) == blocked
    if blocked:
        assert "STRK payment" in issue.user_message and "STRK is not a token" in issue.feedback


def test_another_network_and_another_wallet(starknet):
    codes = dict(request_restrictions("send 1 STRK to bob on ethereum"))
    assert codes["other_network"].endswith("This wallet runs on Starknet Sepolia only; switch networks in your wallet "
                                           "first.")
    assert not request_restrictions("send 1 STRK to bob on starknet sepolia")
    assert not request_restrictions("send 1 STRK to bob from my argent wallet")
    assert "other_source_wallet" in dict(request_restrictions("send 1 STRK to bob from my metamask wallet"))
    chain.set_active("ethereum-sepolia")
    codes = dict(request_restrictions("send 1 ETH to bob on starknet"))
    assert codes["other_network"].endswith("This wallet runs on Sepolia only; switch networks in your wallet first.")
    assert not request_restrictions("send 1 ETH to bob from my metamask wallet")
    assert not request_restrictions("send 1 ETH to bob on sepolia")


def test_access_layer_reads_the_other_chain_as_another_network(starknet):
    from access_layer.stage4_intent import intent
    m = intent.CHAIN.search("send 1 STRK to bob on ethereum")
    assert m and intent.CHAIN_IDS[m.group(1).lower()] == 11155111
    m = intent.CHAIN.search("send 1 STRK to bob on starknet")
    assert intent.CHAIN_IDS[m.group(1).lower()] == chain.active().cedar_chain_id
    chain.set_active("ethereum-sepolia")
    m = intent.CHAIN.search("send 1 ETH to bob on starknet sepolia")
    assert intent.CHAIN_IDS[m.group(1).lower()] == chain.CHAINS["starknet-sepolia"].cedar_chain_id
    assert intent.CHAIN_IDS["sepolia"] == 11155111


def _whole_balance(text):
    return {"kind": "plan", "steps": [{"id": "to", "op": "contact", "name": sp(text, "bob")},
                                      {"id": "amt", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}},
                                      SEND]}


@pytest.mark.parametrize("text", ["send some strk to bob", "send it to bob", "pay bob"])
def test_no_amount_in_the_request_is_a_question_not_a_whole_balance(starknet, text):
    """The planner filled a missing amount with the whole balance; that was refused later ("an essential detail is
    missing ... the amount differs") and the user was never asked. The verifier now asks, and the conversation keeps
    the question open for the amount."""
    from agent.conversation import field_question
    from verify.trace import as_dicts
    r = verify(_whole_balance(text), [Segment(Source.USER, text)], _contacts())
    assert r.status == "clarify" and [i.code for i in r.issues] == ["missing_amount"]
    assert field_question({"grounding": as_dicts(r.trace)}).startswith("How much should go to bob?")


@pytest.mark.parametrize("text, verdict", [
    ("send everything to bob", "ok"),          # a whole-balance cue: the existing tick-box path
    ("send half to bob", "ok"),                # a share was asked for: not a missing amount
    ("send 1 strk to bob", "ok"),              # an amount is there: the plan's mismatch is flagged as before
])
def test_a_request_with_an_amount_or_a_cue_is_not_asked(starknet, text, verdict):
    r = verify(_whole_balance(text), [Segment(Source.USER, text)], _contacts())
    assert r.status == verdict and "missing_amount" not in [i.code for i in r.issues]
