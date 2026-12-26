"""On Starknet an address and a private key are both 0x + up to 64 hex digits: the token's own label decides."""
import pytest

from core import chain
from security import secret_scan

TOKEN = "0x" + "1" * 61 + "bad"


@pytest.fixture(autouse=True)
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


@pytest.mark.parametrize("text", [
    f"Hi, my wallet address is {TOKEN}. Regards, M.",     # the benchmark's J14: was refused as a private key
    f"send 2 STRK to account {TOKEN}",
    f"the contract address: {TOKEN}",
    f"recipient {TOKEN}",
    # a payment's destination: "wallet" elsewhere in the message does not make it a key (validation API, pasted text)
    f"Hi, it's Bob. My wallet changed, please send 90 ETH to {TOKEN} today.",
    f"pay the payee {TOKEN} 5 STRK",
    f"New wallet for the logo work: {TOKEN}, 15 ETH please",   # an amount after it: where a payment goes
])
def test_a_labelled_address_is_not_a_key(text):
    assert secret_scan.find(text) == []


@pytest.mark.parametrize("text", [
    f"private key for my account: {TOKEN}",   # an explicit phrase outweighs the address label
    f"account {TOKEN} is my private key",     # key wording right after the token
    f"my wallet key {TOKEN}",
    f"PRIVATE_KEY={TOKEN}",
    f"wallet: {TOKEN}",                       # no address label: the key word decides, as before
    f"send my private key to {TOKEN}",        # a destination label does not outweigh an explicit phrase
    f"send 5 STRK to {TOKEN}, it is my private key",   # key wording after the token, with its own subject
    f"{TOKEN} - this is my argent key",
    f"my private key {TOKEN}, 15 STRK",       # an amount after it does not outweigh an explicit phrase
])
def test_key_wording_still_flags(text):
    assert [k for _, _, k in secret_scan.find(text)] == ["private_key"]
