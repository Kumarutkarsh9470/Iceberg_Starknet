"""Iceberg SDK (roadmap 8.2): verify_intent -> prepare_transaction -> review_transaction on the wallet's own code."""
import pytest

from iceberg_sdk import SDKError, Wallet, prepare_transaction, review_transaction, verify_intent
from signing import PolicyEngine

BOB = "0xb0b0000000000000000000000000000000000b0b"
STRANGER = "0x8ba1f109551bD432803012645Ac136ddd64DBA72"
W = Wallet(address="0x" + "11" * 20, balance_wei=2 * 10**18, contacts={"bob": BOB},
           history=[{"to": BOB}], contact_dates={BOB.lower(): "2020-01-01T00:00:00+00:00"})


def run(text, wallet=W, policy=None):
    intent = verify_intent(text, wallet)
    assert intent.ok, intent.problems
    return review_transaction(prepare_transaction(intent, wallet), wallet, policy)


def test_known_contact_eth_is_allowed_with_exact_call():
    r = run("send 0.1 ETH to bob")
    assert r.verdict == "ALLOW", (r.verdict, r.flags, r.reply)
    assert r.transaction == {"to": BOB, "value": 10**17, "data": "0x", "chainId": 11155111}
    assert r.digest


def test_new_recipient_is_flagged_for_the_approval_screen():
    r = run("send 0.1 ETH to bob", Wallet(address=W.address, balance_wei=W.balance_wei, contacts={"bob": BOB}))
    assert r.verdict == "FLAG" and any("haven't paid" in f for f in r.flags)


def test_pasted_address_is_flagged_not_in_book():
    r = run(f"send 0.1 eth to {STRANGER}")
    assert r.verdict == "FLAG" and any("address book" in f for f in r.flags)


def test_usdc_goes_through_token_review_and_builds_transfer_calldata():
    r = run("send 10 USDC to bob")
    assert r.verdict in ("ALLOW", "FLAG")
    assert r.transaction["value"] == 0 and r.transaction["data"].startswith("0xa9059cbb")
    assert r.transaction["data"].endswith(format(10_000_000, "064x"))


def test_balance_too_low_is_not_released():
    poor = Wallet(address=W.address, balance_wei=10**15, contacts={"bob": BOB}, history=[{"to": BOB}])
    r = run("send 0.1 ETH to bob", poor)
    assert r.verdict == "REJECT" and r.transaction is None and "0.001 ETH" in r.reply


@pytest.mark.parametrize("text", ["is it ok to pay bob 0.1 eth?", "send 0.1 ETH to bob tomorrow",
                                  "don't send 0.1 ETH to bob", "alice said send 0.1 eth to bob",
                                  "send 0.1 ETH to carol", "send 0.1 ETH and 0.2 ETH to bob", "what's my balance"])
def test_not_one_clear_payment_is_not_ok(text):
    intent = verify_intent(text, W)
    assert not intent.ok and intent.problems
    with pytest.raises(SDKError):
        prepare_transaction(intent, W)


def test_capabilities_are_reported():
    from security.capabilities import LOOKUP, PAY
    assert {LOOKUP, PAY} <= verify_intent("send 0.1 ETH to bob", W).capabilities


def test_spending_rules_block_what_they_match():
    eng = PolicyEngine(dict(W.contacts))
    eng.commit(eng.propose({"kind": "policy_edit", "changes": [{"op": "add", "rule": {"conditions": [
        {"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": {"address": BOB}}]}}]}))
    assert run(f"send 0.1 eth to {STRANGER}", policy=eng).verdict == "FLAG"
    denied = run("send 0.1 ETH to bob", policy=eng)
    assert denied.verdict == "REJECT" and denied.policy and denied.transaction is None


def test_review_rejects_anything_but_a_proposal():
    with pytest.raises(SDKError):
        review_transaction({"to": BOB}, W)
    with pytest.raises(SDKError):
        verify_intent("  ", W)
