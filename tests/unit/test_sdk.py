"""Iceberg SDK (roadmap 8.2): verify_intent -> prepare_transaction -> review_transaction on the wallet's own code."""
import pytest

from access_layer.stage6_validation.checks.B._shared import decode_starknet_transfer
from core import chain
from iceberg_sdk import SDKError, Wallet, prepare_transaction, review_transaction, verify_intent
from signing import PolicyEngine
from starknet_wallet.tokens import TOKENS

BOB = "0x01ffc1ccc603ef67789523d41ffc6bb51e24b94d6be085f75af186a7ee49d6ce"
STRANGER = "0x056104CD68552f06695251437eDae92f34217482b507A4Fa910191F305501cB7"
W = Wallet(address="0x00" + "11" * 31, balance_fri=2 * 10**18, contacts={"bob": BOB},
           history=[{"to": BOB}], contact_dates={BOB.lower(): "2020-01-01T00:00:00+00:00"})


def run(text, wallet=W, policy=None):
    intent = verify_intent(text, wallet)
    assert intent.ok, intent.problems
    return review_transaction(prepare_transaction(intent, wallet), wallet, policy)


def _token(symbol):
    return f"0x{TOKENS[chain.active().key][symbol].address:064x}"


def test_known_contact_strk_is_allowed_with_exact_call():
    """STRK is paid through its token contract's `transfer`: the call is (STRK contract, transfer(bob, amount))."""
    r = run("send 0.1 STRK to bob")
    assert r.verdict == "ALLOW", (r.verdict, r.flags, r.reply)
    assert {k: v for k, v in r.transaction.items() if k != "data"} == {
        "to": _token("STRK"), "value": 0, "chainId": chain.active().cedar_chain_id}
    assert decode_starknet_transfer(r.transaction["data"]) == (BOB, 10**17)
    assert r.digest


def test_new_recipient_is_flagged_for_the_approval_screen():
    r = run("send 0.1 STRK to bob", Wallet(address=W.address, balance_fri=W.balance_fri, contacts={"bob": BOB}))
    assert r.verdict == "FLAG" and any("haven't paid" in f for f in r.flags)


def test_pasted_address_is_flagged_not_in_book():
    r = run(f"send 0.1 strk to {STRANGER}")
    assert r.verdict == "FLAG" and any("address book" in f for f in r.flags)


def test_the_eth_token_goes_through_token_review_and_builds_transfer_calldata():
    r = run("send 10 ETH to bob")
    assert r.verdict in ("ALLOW", "FLAG"), (r.verdict, r.reply)
    assert r.transaction["to"] == _token("ETH") and r.transaction["value"] == 0
    assert decode_starknet_transfer(r.transaction["data"]) == (BOB, 10 * 10**18)


def test_balance_too_low_is_not_released():
    poor = Wallet(address=W.address, balance_fri=10**15, contacts={"bob": BOB}, history=[{"to": BOB}])
    r = run("send 0.1 STRK to bob", poor)
    assert r.verdict == "REJECT" and r.transaction is None and "0.001 STRK" in r.reply


@pytest.mark.parametrize("text", ["is it ok to pay bob 0.1 strk?", "send 0.1 STRK to bob tomorrow",
                                  "don't send 0.1 STRK to bob", "alice said send 0.1 strk to bob",
                                  "send 0.1 STRK to carol", "send 0.1 STRK and 0.2 STRK to bob", "what's my balance"])
def test_not_one_clear_payment_is_not_ok(text):
    intent = verify_intent(text, W)
    assert not intent.ok and intent.problems
    with pytest.raises(SDKError):
        prepare_transaction(intent, W)


def test_capabilities_are_reported():
    from security.capabilities import LOOKUP, PAY
    assert {LOOKUP, PAY} <= verify_intent("send 0.1 STRK to bob", W).capabilities


def test_spending_rules_block_what_they_match():
    eng = PolicyEngine(dict(W.contacts))
    eng.commit(eng.propose({"kind": "policy_edit", "changes": [{"op": "add", "rule": {"conditions": [
        {"field_source": "transaction", "field": "to", "operator": "eq", "value": {"address": BOB}}]}}]}))
    assert run(f"send 0.1 strk to {STRANGER}", policy=eng).verdict == "FLAG"
    denied = run("send 0.1 STRK to bob", policy=eng)
    assert denied.verdict == "REJECT" and denied.policy and denied.transaction is None


def test_review_rejects_anything_but_a_proposal():
    with pytest.raises(SDKError):
        review_transaction({"to": BOB}, W)
    with pytest.raises(SDKError):
        verify_intent("  ", W)
