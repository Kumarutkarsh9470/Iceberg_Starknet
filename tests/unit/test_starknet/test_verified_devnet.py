"""The storage layout verified reads rely on (starknet_wallet/verified.py), checked against a deployed IcebergAccount.

starknet-devnet serves no storage proofs, but it answers starknet_getStorageAt: every slot verified.read_account
proves must hold what the account's own view functions return. (The proofs themselves: test_proofs.py.)
"""
from .test_signer_devnet import STRK_UNIT, pytestmark, starknet_chain, wallet  # noqa: F401


def test_storage_slots_hold_what_the_views_return(wallet):
    from starknet_wallet import owner, tokens
    from starknet_wallet.verified import ACCOUNT_VARS, BALANCES_VAR, slot

    signer, bob = wallet(eth_limits=(3 * STRK_UNIT, 7 * STRK_UNIT))
    rpc, account = signer.rpc, int(signer.wallet, 16)
    block = {"block_number": rpc.latest_block()["block_number"]}
    listed = {"STRK": tokens.STRK.address, "ETH": tokens.ETH.address}
    stranger = 0xBAD
    state = owner.read_state(rpc, account, listed, (int(bob, 16), stranger), block=block)

    def at(contract, key):
        return int(rpc.call("starknet_getStorageAt", {"contract_address": f"0x{contract:064x}", "key": hex(key),
                                                       "block_id": block}), 16)

    def u256(contract, key):
        return at(contract, key) + (at(contract, key + 1) << 128)

    stored = {name: at(account, slot(name)) for name in ACCOUNT_VARS}
    assert stored["owner"] == state["owner"] and stored["guardian"] == state["guardian"]
    assert (stored["session_key"], stored["session_expiry"]) == (state["session_key"], state["session_expiry"])
    assert stored["session_key"] == signer.public_key and stored["session_expiry"] > 0
    assert bool(stored["paused"]) is state["paused"] is False
    assert (stored["fee_per_tx"], stored["fee_daily"]) == (state["fee_per_tx"], state["fee_daily"]) == (10 ** 17, 10 ** 18)
    assert (stored["delay"], stored["queued_len"]) == (state["delay"], state["queued_count"])
    for sym, token in listed.items():
        assert u256(account, slot("token_per_tx", token)) == state["tokens"][sym]["per_tx"]
        assert u256(account, slot("token_daily", token)) == state["tokens"][sym]["daily"]
        lo, hi = rpc.view(token, "balance_of", account, block=block)
        assert u256(token, slot(BALANCES_VAR, account)) == lo + (hi << 128)
    assert state["tokens"]["ETH"]["per_tx"] == 3 * STRK_UNIT and state["tokens"]["STRK"]["daily"] == 12 * STRK_UNIT
    assert at(account, slot("recipients", int(bob, 16))) == 1 and state["recipients"][int(bob, 16)]
    assert at(account, slot("recipients", stranger)) == 0 and not state["recipients"][stranger]
    assert u256(tokens.STRK.address, slot(BALANCES_VAR, account)) == 20 * STRK_UNIT
