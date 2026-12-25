"""Executor texts on the agent path name the chain's native asset (STRK on Starknet) and offer only what the chain has;
on Ethereum they are unchanged."""
from types import SimpleNamespace

import pytest

from core import Label, Labeled, Wei, chain, parse_address
from executor import tools
from executor.models import StepError

BOB_HEX = "0x" + "b0b".rjust(64, "0")


@pytest.fixture
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


def _ex():
    return SimpleNamespace(sends=0, ctx=SimpleNamespace(contacts={}, validate_send=None))


def _labeled(value):
    return Labeled(value, frozenset({Label.USER}))


@pytest.mark.parametrize("key, symbol", [("starknet-sepolia", "STRK"), ("ethereum-sepolia", "ETH")])
def test_a_displayed_amount_is_in_the_native_asset(key, symbol):
    previous = chain.set_active(key)
    try:
        shown = tools.display_extraction(_ex(), "show", {"data": _labeled(Wei(5))}).value
    finally:
        chain.set_active(previous.key)
    assert shown["currency"] == symbol


def test_a_zero_payment_names_strk(starknet):
    args = {"to": _labeled(parse_address(BOB_HEX)), "amount": _labeled(Wei(0))}
    with pytest.raises(StepError) as e:
        tools.send_transaction(_ex(), "tx", args)
    assert e.value.message == "Nothing was sent: the amount is 0 STRK."
