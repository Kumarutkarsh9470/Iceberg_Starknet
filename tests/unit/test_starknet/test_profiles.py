"""Starknet wallet files (starknet_wallet/profiles.py) and the per-chain data folder (policy_wallet/config.py)."""
import json

import pytest

pytest.importorskip("starknet_py")

from core import chain  # noqa: E402
from policy_wallet import config, keystore  # noqa: E402

ADMIN = "0x064b48806902a367c8598f4f95c305e8c1a1acba5f082d294a43793113115691"
OTHER = "0x078662e7352d062084b0010068b99288486c2d8b914f6e2a55ce945f8792c8b1"
ACCOUNT = f"0x{0x123456789ABCDEF0123456789ABCDEF:064x}"
PASSWORD = "correct horse battery staple"


@pytest.fixture
def starknet_chain():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


@pytest.fixture
def root(tmp_path, monkeypatch, starknet_chain):
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    monkeypatch.setattr(keystore, "SCRYPT_N", 2 ** 10)
    return tmp_path


def test_each_chain_has_its_own_data_folder(monkeypatch, tmp_path):
    import importlib
    import app_paths
    importlib.import_module("iceberg_engine")       # the engine sets config.data_folder from core.chain
    monkeypatch.delenv("ICEBERG_SESSION_ROOT", raising=False)
    monkeypatch.setenv(app_paths.ENV_DATA_DIR, str(tmp_path))
    assert config.root() == tmp_path / "signer_data" / "policy_wallet"          # Ethereum: as it always was
    previous = chain.set_active("starknet-sepolia")
    try:
        assert config.root() == tmp_path / "signer_data" / "starknet_wallet"
    finally:
        chain.set_active(previous.key)
    assert config.root() == tmp_path / "signer_data" / "policy_wallet"
    assert {c.data_folder for c in chain.CHAINS.values()} == {"policy_wallet", "starknet_wallet"}


def test_create_writes_a_stark_session_key_and_a_starknet_policy(root):
    from starknet_wallet import profiles
    from starknet_wallet.policy import StarknetSignerPolicy
    info = profiles.create("Daily spend", PASSWORD, ADMIN.upper().replace("0X", "0x"))
    d = root / "profiles" / info["id"]
    ks = json.loads((d / "session_keystore.json").read_text())
    assert len(ks["address"]) == 66 and info["session_address"] == ks["address"]
    key = keystore.decrypt_key(keystore.Keystore.load(d / "session_keystore.json"), PASSWORD)
    from starknet_py.net.signer.key_pair import KeyPair
    assert f"0x{KeyPair.from_private_key(int.from_bytes(key, 'big')).public_key:064x}" == ks["address"]
    policy = StarknetSignerPolicy.load(d / "signer_policy.json")
    assert (policy.chain, policy.max_per_tx, policy.daily_limit) == ("starknet-sepolia", 5 * 10 ** 18, 10 * 10 ** 18)
    assert info["admin"] == ADMIN and info["chain_id"] == "SN_SEPOLIA" and info["wallet"] is None
    assert profiles.belongs_to(info, ADMIN) and not profiles.belongs_to(info, OTHER)
    for bad, text in [(("", PASSWORD, ADMIN), "name"), (("x", "short", ADMIN), "password"),
                      (("x", PASSWORD, "0x" + "f" * 64), "not a Starknet address")]:
        with pytest.raises(profiles.ProfileError, match=text):
            profiles.create(*bad)


def test_limits_expiry_and_the_recorded_account(root):
    from starknet_wallet import profiles
    pid = profiles.create("w", PASSWORD, ADMIN)["id"]
    profiles.set_limits(pid, "2.5", "7", expires_at=1_900_000_000, update_expiry=True)
    raw = profiles.policy_raw(pid)
    assert (raw["maxPerTx"], raw["dailyLimit"], raw["sessionExpiresAt"]) == ("2.5", "7", 1_900_000_000)
    for per, day, text in [("0", "1", "greater than zero"), ("3", "2", "cannot be above"), ("1e3", "2e3", "plain STRK")]:
        with pytest.raises(profiles.ProfileError, match=text):
            profiles.set_limits(pid, per, day)
    assert profiles.policy_raw(pid)["maxPerTx"] == "2.5"          # a refused edit leaves the file as it was
    profiles.set_session_expiry(pid, 0)
    assert profiles.policy_raw(pid)["sessionExpiresAt"] == 0
    with pytest.raises(profiles.ProfileError, match="set up for SN_SEPOLIA"):
        profiles.record_wallet(pid, ACCOUNT, ADMIN, "SN_MAIN")
    with pytest.raises(profiles.ProfileError, match="session key"):
        profiles.record_wallet(pid, profiles.describe(pid)["session_address"], ADMIN, "SN_SEPOLIA")
    profiles.record_wallet(pid, "0x123456789ABCDEF0123456789ABCDEF", ADMIN, "SN_SEPOLIA")
    info = profiles.describe(pid)
    assert info["wallet"] == ACCOUNT and info["owner"] == ADMIN       # canonical: 0x + 64 lowercase


def test_queued_owner_calls_are_remembered(root):
    from starknet_wallet import profiles
    pid = profiles.create("w", PASSWORD, ADMIN)["id"]
    assert profiles.queued(pid) == {}
    profiles.remember_queued(pid, 3, "add_recipient", [int(OTHER, 16)], "Allow a recipient")
    profiles.remember_queued(pid, 4, "unpause", [], "Unpause the account")
    assert profiles.queued(pid)[3] == {"entrypoint": "add_recipient", "calldata": [int(OTHER, 16)],
                                       "title": "Allow a recipient"}
    profiles.forget_queued(pid, 3)
    assert list(profiles.queued(pid)) == [4]
