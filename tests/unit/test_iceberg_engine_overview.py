"""Account home overview (pw.overview): one read per wallet, each naming only its own wallet, so a failed read
leaves the other rows and their order alone."""

# TUNABLE PARAMETERS
WALLETS = [("alpha", "0x00" + "11" * 31), ("bravo", "0x00" + "22" * 31), ("charlie", "0x00" + "33" * 31)]

import threading

import pytest

from policy_wallet import rpc as rpc_module


@pytest.fixture
def overview(monkeypatch):
    """pw.overview with the chain replaced: records which wallet each read was for and with which address."""
    from iceberg_engine import auth, payments, starknet_views
    reads = []
    lock = threading.Lock()

    def summary(pid, wallet):
        with lock:
            reads.append((pid, wallet))
        if pid == "bravo":
            raise rpc_module.RpcError("down")
        return {"balance_eth": "1", "unit": "STRK", "wallet_address": wallet}

    monkeypatch.setattr(auth, "role", lambda: "admin")
    monkeypatch.setattr(payments, "_wallets", lambda: [{"id": pid, "wallet": addr} for pid, addr in WALLETS]
                        + [{"id": "no-contract", "wallet": None}])
    monkeypatch.setattr(payments, "_last_payment", lambda pid: None)
    monkeypatch.setattr(starknet_views, "summary", summary)
    return payments, reads


def test_each_wallet_is_read_alone_under_its_own_name(overview):
    payments, reads = overview
    payments.op_overview({}, None)
    assert sorted(reads) == sorted(WALLETS)          # one read per wallet with a contract, only its own address


def test_a_failed_wallet_does_not_hide_the_others_and_order_is_kept(overview):
    payments, _ = overview
    rows = payments.op_overview({}, None)["wallets"]
    assert [r["id"] for r in rows] == ["alpha", "bravo", "charlie", "no-contract"]
    assert rows[0]["balance_eth"] == "1" and rows[2]["balance_eth"] == "1"
    assert rows[1]["error"] == "unreadable" and "balance_eth" not in rows[1]
    assert "error" not in rows[3]                                       # no contract yet: nothing to read


def test_overview_needs_the_admin(monkeypatch):
    from iceberg_engine import EngineError, auth, payments
    monkeypatch.setattr(auth, "role", lambda: "session")
    with pytest.raises(EngineError, match="admin"):
        payments.op_overview({}, None)
