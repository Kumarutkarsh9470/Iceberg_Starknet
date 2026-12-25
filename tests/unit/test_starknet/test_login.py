"""The SNIP-12 message of the Starknet admin login (iceberg_engine/auth_starknet.py), without a network."""
import pytest

pytest.importorskip("starknet_py")

from core import chain  # noqa: E402

ACCOUNT = 0x064B48806902A367C8598F4F95C305E8C1A1ACBA5F082D294A43793113115691
# getMessageHash of the same typed data in starknet.js 7.1.0 and 10.8.0 (what Argent X and Braavos build on), run
# once on 2026-12-25: the engine must hash exactly what the wallet signs.
STARKNET_JS_HASH = 0x2E1807BFCFDDD22CC47CF0F2C65E44D734379E516E7F35A4FAC5989E8AD7DD9


@pytest.fixture
def starknet_chain():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


def test_the_login_message_hashes_as_starknet_js_hashes_it(starknet_chain):
    from starknet_py.utils.typed_data import TypedData
    from iceberg_engine import auth_starknet
    td = auth_starknet.typed_data(0xDEADBEEF1234567890ABCDEF12345678, "2026-12-25 10:00:00 UTC")
    assert td["domain"] == {"name": "Iceberg", "version": "1", "chainId": "SN_SEPOLIA", "revision": "1"}
    assert td["message"]["statement"] == auth_starknet.STATEMENT
    assert TypedData.from_dict(td).message_hash(ACCOUNT) == STARKNET_JS_HASH
    other = auth_starknet.typed_data(0xDEADBEEF1234567890ABCDEF12345679, "2026-12-25 10:00:00 UTC")
    assert TypedData.from_dict(other).message_hash(ACCOUNT) != STARKNET_JS_HASH      # the nonce is signed


def test_auth_status_names_what_the_chain_offers(tmp_path, monkeypatch):
    from core import chain
    from iceberg_engine import auth
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path))             # no real wallet data is read
    monkeypatch.delenv("POLICY_WALLET_RPC_URL", raising=False)
    previous = chain.active()
    try:
        chain.set_active("ethereum-sepolia")
        eth = auth.chain_public()
        assert (eth["native"], eth["owner_wallet"], eth["address_chars"], eth["login_rpc"]) == ("ETH", "MetaMask", 42, None)
        assert eth["phone"] is True and eth["pc_accounts"] is True and "private" in eth["capabilities"]
        assert (eth["short_name"], eth["network_id"], eth["contract"]) == ("Sepolia", "11155111", "PolicyWallet")
        chain.set_active("starknet-sepolia")
        sn = auth.status()["chain"]
        assert sn["key"] == "starknet-sepolia" and sn["login_rpc"]["host"] is None
        assert (sn["short_name"], sn["network_id"], sn["contract"]) == ("Starknet Sepolia", "SN_SEPOLIA", "IcebergAccount")
    finally:
        chain.set_active(previous.key)
