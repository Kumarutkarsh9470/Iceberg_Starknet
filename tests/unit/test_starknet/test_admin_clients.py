"""Every RPC client a Starknet admin op opens is closed when the op ends, also when it raises (each client keeps a
connection alive)."""
import importlib

import pytest

from core import chain

importlib.import_module("iceberg_engine")
from iceberg_engine import EngineError, admin_starknet  # noqa: E402
from starknet_wallet.rpc import StarknetRpc  # noqa: E402


@pytest.fixture
def closed(monkeypatch):
    seen = []
    previous = chain.active()
    chain.set_active("starknet-sepolia")
    monkeypatch.setattr(admin_starknet, "_rpc_url", lambda: "http://127.0.0.1:9/rpc")
    monkeypatch.setattr(StarknetRpc, "close", lambda self: seen.append(self))
    yield seen
    chain.set_active(previous.key)


def test_an_op_closes_every_client_it_opened(closed):
    made = []

    def op(params, event):
        made.extend([admin_starknet._rpc("w1"), admin_starknet._rpc("w1")])
        return {"ok": True}
    assert admin_starknet._closing_rpcs(op)({}, None) == {"ok": True}
    assert len(made) == 2 and closed == made


def test_an_op_that_raises_still_closes_its_clients(closed):
    made = []

    def op(params, event):
        made.append(admin_starknet._rpc("w1"))
        raise EngineError("refused", "no")
    with pytest.raises(EngineError):
        admin_starknet._closing_rpcs(op)({}, None)
    assert closed == made and len(made) == 1


def test_a_client_opened_outside_an_op_is_left_to_its_caller(closed):
    r = admin_starknet._rpc("w1")           # starknet_views and the signer close their own
    assert closed == [] and admin_starknet._OPENED.get() is None
    r.close()
    assert closed == [r]


def test_a_failed_chain_check_closes_the_client(closed, monkeypatch):
    monkeypatch.setattr(StarknetRpc, "chain_id", lambda self: 0x1234)
    with pytest.raises(EngineError, match="not on Starknet Sepolia"):
        admin_starknet._checked_rpc("w1")
    assert len(closed) == 1


def test_the_dispatcher_wraps_starknet_ops(closed, monkeypatch):
    made = []
    monkeypatch.setitem(admin_starknet.OPS, "admin.test.op", lambda p, e: made.append(admin_starknet._rpc()) or {})
    admin_starknet.op("admin.test.op", None)({}, None)
    assert closed == made and len(made) == 1
