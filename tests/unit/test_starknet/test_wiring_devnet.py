"""The engine wiring against starknet-devnet: the owner's Cedar rules at the signing boundary of the Starknet signer,
and a token payment through the executor's asset tool and StarknetWalletAccount, mined. Same setup and skip rule as
test_signer_devnet (a running devnet and the built contract)."""
import pytest

from approval.models import digest
from core import chain, parse_address

from .test_signer_devnet import PASSWORD, STRK_UNIT, _strk_balance, pytestmark, starknet_chain, wallet  # noqa: F401

SN = chain.CHAINS["starknet-sepolia"]


def _rules(*conditions, contacts=None):
    from bridge import CedarConnector
    from signing import PolicyEngine, TransactionSecurityModule
    from signing.conditions import make_resolver
    from signing.rules import parse_rule
    contacts = contacts or {}
    rules = tuple(parse_rule({"conditions": [c]}, "rule", make_resolver(contacts)) for c in conditions)
    return CedarConnector(TransactionSecurityModule(PolicyEngine(contacts, rules, smt_enabled=False)))


def _over(amount: str):
    return {"field_source": "ethereum_transaction", "field": "value", "operator": "gt",
            "value": {"amount": amount, "unit": "STRK"}}


def _to(address: str):
    return {"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": {"address": address}}


def test_status_gives_both_chain_ids(wallet):
    signer, _ = wallet()
    s = signer.status()
    assert s["chain_id"] == SN.cedar_chain_id and s["network_chain_id"] == hex(0x534E5F5345504F4C4941)


def test_cedar_rules_are_checked_when_signing(wallet):
    """The account allows 5 STRK a payment; the owner's Cedar rule allows 2. 3 STRK is prepared (the account would
    take it) and refused at the signing boundary; 1 STRK is signed and mined."""
    from policy_wallet import flow
    signer, bob = wallet()
    signer.authorize_send = flow.make_send_authorizer(_rules(_over("2")))
    before = _strk_balance(signer, bob)
    big = signer.prepare_send(bob, 3 * STRK_UNIT, "bob")
    result = signer.approve_and_send(big.payload["pendingId"], digest(big), PASSWORD)
    assert result.status == "rejected" and "2 STRK" in result.reason, result
    small = signer.prepare_send(bob, STRK_UNIT, "bob")
    result = signer.approve_and_send(small.payload["pendingId"], digest(small), PASSWORD)
    assert result.status == "sent" and result.extra.get("mined"), result
    assert _strk_balance(signer, bob) == before + STRK_UNIT


def test_cedar_recipient_rule_stops_a_token_payment(wallet):
    from policy_wallet import flow
    signer, bob = wallet(eth_limits=(STRK_UNIT // 2, STRK_UNIT))
    signer.authorize_send = flow.make_send_authorizer(_rules(_to(bob)))
    prepared = signer.prepare_send_token("ETH", bob, 10 ** 17, "bob")
    result = signer.approve_and_send(prepared.payload["pendingId"], digest(prepared), PASSWORD)
    assert result.status == "rejected", result


def _eth_balance(signer, who: str) -> int:
    from starknet_wallet import tokens
    lo, hi = signer.rpc.view(tokens.ETH.address, "balance_of", int(who, 16))
    return lo + (hi << 128)


def test_a_token_payment_through_the_executor_is_mined(wallet):
    """executor.node's asset tool (Cedar recipient check) -> StarknetWalletAccount -> the signer -> approval."""
    from executor.node import policy_wallet_asset
    from policy_wallet import flow
    from starknet_wallet.agent import StarknetWalletAccount
    signer, bob = wallet(eth_limits=(STRK_UNIT // 2, STRK_UNIT))
    rules = _rules(_over("2"))                      # an amount rule: it judges STRK, not the ETH token
    signer.authorize_send = flow.make_send_authorizer(rules)
    account = StarknetWalletAccount.connect(signer)
    account.contacts["bob"] = parse_address(bob)
    before = _eth_balance(signer, bob)
    prepared = policy_wallet_asset(rules, account)("prepare_send_token",
                                                   {"asset": "ETH", "amount": "0.25", "to": parse_address(bob)})
    assert prepared.payload["call"]["symbol"] == "ETH" and prepared.payload["call"]["amount"] == str(25 * 10 ** 16)
    assert any(line.startswith("Send 0.25 ETH to bob") for line in prepared.summary)
    result = signer.approve_and_send(prepared.payload["pendingId"], digest(prepared), PASSWORD)
    assert result.status == "sent" and result.extra.get("mined"), result
    assert _eth_balance(signer, bob) == before + 25 * 10 ** 16
    assert account.transaction_history(account.own_address).page["items"][0]["amount"] == "0.25 ETH"
