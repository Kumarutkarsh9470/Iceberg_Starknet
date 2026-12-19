"""P0-1 secret-entry channel (iceberg_engine.vault): sealed per PC account, listed by label only, revealed only with
the account password, never readable by another account."""

# TUNABLE PARAMETERS
ALICE = "0x" + "a1" * 20
BOB = "0x" + "b2" * 20
MN12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

import json

import pytest

import at_rest
import iceberg_engine as eng
from iceberg_engine import vault


@pytest.fixture(autouse=True)
def root(monkeypatch, tmp_path):
    from policy_wallet import config
    monkeypatch.setattr(at_rest, "KDF_N", 2 ** 10)
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path / "pw"))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    config.root().mkdir(parents=True)
    yield config.root()
    at_rest.lock()


def _login(address):
    key, _ = at_rest.new_wrapped_key(address, "pw-" + address[-4:])
    at_rest.unlock(address, key)
    return key


def test_needs_a_logged_in_pc_account():
    with pytest.raises(eng.EngineError):
        vault.op_list({}, None)


def test_put_lists_labels_only_and_seals_the_value(root):
    _login(ALICE)
    out = vault.op_put({"label": "old MetaMask", "value": MN12}, None)
    assert out == {"entries": [{"label": "old MetaMask", "kind": "mnemonic", "chars": len(MN12),
                                "added": out["entries"][0]["added"]}]}
    assert MN12 not in json.dumps(out)
    (path,) = (root / vault.VAULT_DIR).glob("*.json")
    assert "abandon" not in path.read_text(encoding="utf-8") and at_rest.is_sealed(path.read_text(encoding="utf-8"))
    assert vault.op_delete({"label": "old MetaMask"}, None) == {"entries": []}


def test_another_account_cannot_read_it(root):
    _login(ALICE)
    vault.op_put({"label": "rpc", "value": "https://eth-sepolia.g.alchemy.com/v2/aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH"}, None)
    at_rest.lock()
    _login(BOB)
    assert vault.op_list({}, None) == {"entries": []}   # Bob's own (empty) box; Alice's file is sealed for Alice


def test_labels_must_not_be_secrets():
    _login(ALICE)
    with pytest.raises(eng.EngineError):
        vault.op_put({"label": MN12, "value": "x1"}, None)


def test_reveal_needs_the_account_password(monkeypatch):
    from iceberg_engine import accounts, auth
    key = _login(ALICE)
    vault.op_put({"label": "seed", "value": MN12}, None)
    monkeypatch.setattr(auth._A, "account", ALICE)

    def verify(address, password):
        if password != "right":
            raise eng.EngineError("bad_password", "wrong password")
        return {"data_key": key}
    monkeypatch.setattr(accounts, "verify_login", verify)
    with pytest.raises(eng.EngineError):
        vault.op_reveal({"label": "seed", "password": "wrong"}, None)
    assert vault.op_reveal({"label": "seed", "password": "right"}, None) == {"label": "seed", "value": MN12}


def test_ops_are_registered_and_gated():
    from iceberg_engine import auth
    assert {"vault.list", "vault.put", "vault.delete", "vault.reveal"} <= set(eng.OPS) & set(auth.PUBLIC)
