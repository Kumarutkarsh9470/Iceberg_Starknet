"""The access layer on Starknet Sepolia: what the reader takes as an asset or a network, the pinned registry, the
transfer the B build writes, and capability gating. Ethereum Sepolia (the default) is covered by the rest of the suite;
the tests here switch the active chain and switch it back."""
from types import SimpleNamespace as NS

import pytest

from core import chain

BOB = "0x05" + "b0b" * 20 + "b0"          # 0x + 64 digits, below 2**251 - 256
OWN = "0x04" + "c1" * 31


@pytest.fixture
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield chain.active()
    chain.set_active(previous.key)


def _amount(text):
    from access_layer.stage4_intent import intent
    amounts = intent.read(text, [])["amounts"]
    assert len(amounts) == 1, amounts
    return amounts[0]


def test_reader_takes_starknet_asset_words(starknet):
    assert _amount("send 5 STRK to bob")["asset"] == "STRK"
    assert (_amount("send 7 fri to bob")["asset"], _amount("send 7 fri to bob")["unit"]) == ("STRK", "fri")
    assert _amount("send 1 eth to bob")["asset"] == "ETH"         # an ERC-20 on Starknet, not the native asset
    assert _amount("send 1 ether to bob")["asset"] == "ETH"
    assert _amount("send STRK 5 to bob")["asset"] == "STRK"       # the unit written before the number
    assert _amount("send 20 USDC to bob")["asset"] == "USDC"     # read, then refused by the registry check (A7)
    # gwei and wei are Ethereum units: on Starknet they name no asset, so the amount has no unit and the reader asks
    assert _amount("send 5 gwei to bob")["asset"] is None


def test_ethereum_reader_does_not_take_starknet_words():
    assert chain.active().key == "ethereum-sepolia"
    assert _amount("send 5 STRK to bob")["asset"] is None
    assert _amount("send 5 gwei to bob")["asset"] == "ETH"


def test_network_names_follow_the_chain(starknet):
    from access_layer.stage4_intent import intent
    from access_layer.world import STARKNET_SEPOLIA
    assert intent.read("send 5 STRK to bob on starknet", [])["chain"] == STARKNET_SEPOLIA
    assert intent.read("send 5 STRK to bob on starknet sepolia", [])["chain"] == STARKNET_SEPOLIA
    assert intent.read("send 5 STRK to bob on sepolia", [])["chain"] == STARKNET_SEPOLIA
    assert intent.read("send 5 STRK to bob on base", [])["chain"] == 8453       # never this session's: A8 refuses
    chain.set_active("ethereum-sepolia")
    assert intent.read("send 5 ETH to bob on sepolia", [])["chain"] == 11155111


def test_words_follow_the_chain(starknet):
    from access_layer import world
    from access_layer.clarification_handling import thread
    from access_layer.stage4_intent import intent
    from executor import ops
    assert {"STRK", "ETH", "Starknet", "Sepolia"} <= set(intent.STOP) and "USDC" not in intent.STOP
    assert {"strk", "fri", "eth", "starknet"} <= set(intent.FRAME_OK) and "gwei" not in intent.FRAME_OK
    assert "eth" in ops.TOKEN_WORDS and "strk" not in ops.TOKEN_WORDS and "fri" not in ops.TOKEN_WORDS
    assert dict(thread.UNIT_CANON) == {"strk": "STRK", "eth": "ETH", "ether": "ETH", "fri": "fri"}
    assert world.unit_example() == "20 STRK, 20 fri and 20 ETH"
    assert world.balance_choice() == "your ETH or your STRK"
    chain.set_active("ethereum-sepolia")
    assert world.unit_example() == "20 ETH, 20 wei and 20 USDC"
    assert world.balance_choice() == "your USDC or your ETH"


def test_registry_matches_the_signer_tokens():
    from access_layer.world import REGISTRY, STARKNET_SEPOLIA
    from starknet_wallet import tokens
    reg = REGISTRY[STARKNET_SEPOLIA]
    assert reg["STRK"]["native"] and reg["STRK"]["contract"] is None and reg["STRK"]["decimals"] == tokens.STRK.decimals
    assert int(reg["ETH"]["contract"], 16) == tokens.ETH.address and reg["ETH"]["decimals"] == tokens.ETH.decimals
    assert set(reg) == set(tokens.TOKENS["starknet-sepolia"])


def test_transfer_encoding_round_trips(starknet):
    from access_layer.stage6_validation.checks.B._shared import decode_starknet_transfer, starknet_transfer_calldata, transfer_calldata
    from starknet_wallet import calls
    amount = 3 * 2 ** 128 + 5
    data = starknet_transfer_calldata(BOB, amount)
    assert data == transfer_calldata(BOB, amount)
    assert decode_starknet_transfer(data) == (BOB, amount)
    call = calls.transfer(0x1, int(BOB, 16), amount)       # the call the signer signs holds the same words
    assert data == "0x" + "".join(f"{x:064x}" for x in (call.selector, *call.calldata))
    assert decode_starknet_transfer("0x" + "0" * 64 + data[66:]) is None     # another selector
    assert decode_starknet_transfer(data[:-2]) is None


def _wallet():
    from core.types import parse_address

    class W:
        own_address = parse_address(OWN)
        contacts = {"bob": parse_address(BOB)}
        contact_dates = {}
        def get_balance(self, a): return NS(value=100 * 10 ** 18)
        def payment_history(self): return []
    return W()


def _span(text):
    return {"span": {"segment": 0, "text": text}}


def _native_plan(amount, unit):
    return {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": _span("bob")},
        {"id": "amt", "op": "amount", "value": _span(amount), "unit": unit},
        {"id": "pay", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}


def _review(text, plan, value, token=None):
    from access_layer.stage6_validation import runner
    from access_layer.world import STARKNET_SEPOLIA
    from core import Segment, Source, Wei
    from core.types import parse_address
    return runner.validate_transfer([Segment(Source.USER, text)], plan, [(parse_address(BOB), Wei(value))], [], _wallet(),
                                    STARKNET_SEPOLIA, token=token)


def test_a_native_strk_send_passes_the_layer(starknet):
    from access_layer.world import STARKNET_SEPOLIA
    out = _review("send 5 STRK to bob", _native_plan("5", "STRK"), 5 * 10 ** 18)
    assert out["verdict"] in ("ALLOW", "FLAG"), out["reply"]
    assert (out["review"]["to"], out["review"]["value_wei"], out["review"]["chain_id"]) == (BOB, str(5 * 10 ** 18), STARKNET_SEPOLIA)


def test_an_eth_request_planned_as_a_strk_send_is_refused(starknet):
    out = _review("send 1 eth to bob", _native_plan("1", "STRK"), 10 ** 18)
    assert out["verdict"] == "REJECT" and out["review"] is None
    assert any(r["id"] == "A3" and r["status"] == "REJECT" for r in out["rules"])


def test_an_eth_token_send_is_reviewed_as_its_transfer_call(starknet):
    from access_layer.world import REGISTRY, STARKNET_SEPOLIA
    contract = REGISTRY[STARKNET_SEPOLIA]["ETH"]["contract"]
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": _span("bob")},
        {"id": "pay", "op": "call", "fn": "prepare_send_token",
         "args": {"to": {"ref": "to"}, "asset": _span("ETH"), "amount": _span("0.5")}}]}
    token = {"symbol": "ETH", "units": 5 * 10 ** 17, "amount": "0.5", "contract": contract}
    out = _review("send 0.5 ETH to bob", plan, 5 * 10 ** 17, token=token)
    assert out["verdict"] in ("ALLOW", "FLAG"), out["reply"]
    assert out["review"]["value_wei"] == "0"


def test_capabilities_follow_the_chain(starknet):
    from core import Segment, Source
    from security import capabilities
    swap = [Segment(Source.USER, "swap 1 STRK for ETH")]
    said, detail = capabilities.refusal(capabilities.issue(swap), "prepare_swap", swap)
    assert "swaps are not available on Starknet Sepolia" in said and "swap" in detail
    send = [Segment(Source.USER, "send 1 STRK to bob")]
    assert capabilities.refusal(capabilities.issue(send), "send_transaction", send) is None
    freeze = [Segment(Source.USER, "freeze my wallet")]
    assert capabilities.refusal(capabilities.issue(freeze), "freeze_wallet", freeze) is None
    chain.set_active("ethereum-sepolia")
    assert capabilities.refusal(capabilities.issue(swap), "prepare_swap", swap) is None


def test_a_bare_strk_amount_asks_for_the_pay_capability(starknet):
    from core import Segment, Source
    from security import capabilities
    segs = [Segment(Source.USER, "5 strk to bob")]
    assert capabilities.PAY in capabilities.issue(segs).families


def test_a_gwei_amount_on_starknet_is_a_question(starknet):
    out = _review("send 5 gwei to bob", _native_plan("5", "STRK"), 5)
    assert out["verdict"] == "CLARIFY" and out["review"] is None
    assert "20 STRK, 20 fri and 20 ETH" in out["reply"]
