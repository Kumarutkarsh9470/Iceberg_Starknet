"""starknet_views.history over a scripted RPC: the fee transfer of an account's own transaction is not a payment, a
reverted payment (only its fee transfer on-chain) shows as failed, an unknown one as pending."""
import importlib

import pytest

from core import chain

importlib.import_module("iceberg_engine")        # hooks the per-chain data folder
from iceberg_engine import starknet_views  # noqa: E402
from starknet_py.hash.selector import get_selector_from_name  # noqa: E402
from starknet_wallet import tokens  # noqa: E402

ACCOUNT = 0xA11CE
BOB = 0xB0B
SEQUENCER = 0x1000
TRANSFER = get_selector_from_name("Transfer")
UNIT = 10**18


def _h(v):
    return f"0x{v:064x}"


def _transfer(tx, to, amount, block):
    return {"transaction_hash": hex(tx), "block_number": block, "keys": [hex(TRANSFER), hex(ACCOUNT), hex(to)],
            "data": [hex(amount), "0x0"]}


class FakeRpc:
    """tx 0xA1: a 2 STRK payment to Bob and its fee; tx 0xA2: the owner's 1 STRK to the sequencer address (a payment,
    not the fee: the fee is another amount); tx 0xA3 (local only) reverted; tx 0xA4 (local only) unknown."""
    events = [_transfer(0xA1, BOB, 2 * UNIT, 11), _transfer(0xA1, SEQUENCER, 4261696 * 10**9, 11),
              _transfer(0xA2, SEQUENCER, UNIT, 12)]
    fees = {0xA1: 4261696 * 10**9, 0xA2: 3 * 10**15}

    def call(self, method, params):
        if method == "starknet_blockNumber":
            return 20
        assert method == "starknet_getEvents"
        f = params[0]
        assert f["keys"] == [[hex(TRANSFER)], [hex(ACCOUNT)]]
        return {"events": self.events if int(f["address"], 16) == tokens.STRK.address else []}

    def batch(self, calls):
        assert all(m == "starknet_getBlockWithTxHashes" for m, _ in calls)
        return [{"timestamp": 1_700_000_000 + p[0]["block_number"], "sequencer_address": hex(SEQUENCER)}
                for _, p in calls]

    def receipts(self, txs):
        out = []
        for tx in txs:
            n = int(tx, 16)
            if n in self.fees:
                out.append({"actual_fee": {"amount": hex(self.fees[n]), "unit": "FRI"}, "block_number": 11})
            elif n == 0xA3:
                out.append({"execution_status": "REVERTED", "block_number": 13})
            else:
                out.append(None)
        return out

    def close(self):
        pass


@pytest.fixture
def views(monkeypatch):
    previous = chain.active()
    chain.set_active("starknet-sepolia")
    monkeypatch.setattr(starknet_views, "_rpc", lambda pid: FakeRpc())
    monkeypatch.setattr(starknet_views, "deploy_block", lambda pid, r, budget, account: 10)
    yield starknet_views
    chain.set_active(previous.key)


def test_fees_are_not_payments_and_local_payments_keep_their_status(views):
    local = [{"tx": "0xa1", "to": _h(BOB), "amount": "2 STRK", "by": "session"},
             {"tx": hex(0xA3), "to": _h(BOB), "amount": "1 STRK", "by": "session"},
             {"tx": hex(0xA4), "to": _h(BOB), "amount": "1 STRK", "by": "session"}]
    out = views.history("w1", _h(ACCOUNT), local, {_h(BOB): "bob"})
    assert out["complete"] and out["error"] is None and out["from_block"] == 10 and out["block"] == 20
    by_tx = {int(r["tx"], 16): r for r in out["rows"]}
    assert set(by_tx) == {0xA1, 0xA2, 0xA3, 0xA4}
    paid = by_tx[0xA1]
    assert (paid["to"], paid["name"], paid["amount"], paid["source"], paid["status"]) == \
        (_h(BOB), "bob", "2 STRK", "both", "confirmed")
    assert paid["fee"] == "0.004261696 STRK"
    owner = by_tx[0xA2]                       # same recipient as a fee would have, but not the receipt's fee
    assert (owner["to"], owner["amount"], owner["by"], owner["fee"]) == (_h(SEQUENCER), "1 STRK", "account", None)
    assert (by_tx[0xA3]["status"], by_tx[0xA3]["source"]) == ("failed", "local")
    assert by_tx[0xA4]["status"] == "pending"
    assert [int(r["tx"], 16) for r in out["rows"]] == [0xA4, 0xA3, 0xA2, 0xA1]     # newest first, pending on top
