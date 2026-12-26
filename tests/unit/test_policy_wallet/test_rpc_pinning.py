"""One operation's reads at one block (RPC spec 3.1), as the verified-reads anchor reads Starknet's state root from
Ethereum L1 (starknet_wallet.anchor): Rpc.pinned() leases the local RPC Handler's served block and pins every "latest"
state read to it, and leaves everything else as it was. No handler: the wire is faked."""

# TUNABLE PARAMETERS
LOCAL = "http://127.0.0.1:8545"
REMOTE = "https://provider.example/v2/key"
BLOCK_HASH = "0x" + "ab" * 32
LEASE_ID = "0123456789abcdef0123456789abcdef"
WALLET = "0x00" + "aa" * 31

import pytest

from policy_wallet import rpc

PIN = {"blockHash": BLOCK_HASH, "requireCanonical": True}


class Wire:
    """Every JSON-RPC item the client sends, and a handler that leases (or, with `lease=None`, does not)."""

    def __init__(self, lease=True):
        self.sent, self.lease = [], lease

    def answer(self, item):
        if item["method"] == "crawler_leaseSnapshot":
            if self.lease is None:
                return {"jsonrpc": "2.0", "id": item["id"], "error": {"code": -32601, "message": "Method not supported"}}
            return {"jsonrpc": "2.0", "id": item["id"], "result": self.lease if isinstance(self.lease, dict) else
                    {"lease": LEASE_ID, "blockNumber": "0x10", "blockHash": BLOCK_HASH, "verified": True, "expiresIn": 30}}
        return {"jsonrpc": "2.0", "id": item["id"], "result": True if item["method"] == "crawler_releaseSnapshot" else "0x1"}

    def post(self, client, message):
        items = message if isinstance(message, list) else [message]
        self.sent.extend((item["method"], item["params"]) for item in items)
        replies = [self.answer(item) for item in items]
        return replies if isinstance(message, list) else replies[0]


@pytest.fixture(autouse=True)
def _no_remembered_endpoints(monkeypatch):
    """Which endpoints have no leases is remembered per process; each test starts without that memory."""
    monkeypatch.setattr(rpc, "_NO_LEASES", set())


@pytest.fixture
def wire(monkeypatch):
    w = Wire()
    monkeypatch.setattr(rpc.Rpc, "_post", lambda self, message: w.post(self, message))
    return w


def test_latest_state_reads_name_the_leased_block_and_the_lease_is_released(wire):
    r = rpc.Rpc(LOCAL)
    call = {"to": WALLET, "data": "0x5c975abb"}
    with r.pinned() as lease:
        assert lease["blockHash"] == BLOCK_HASH
        r.call("eth_getBalance", [WALLET, "latest"])
        r.batch([("eth_call", [call, "latest"]), ("eth_getStorageAt", [WALLET, "0x0"]),
                 ("eth_estimateGas", [call]), ("eth_getTransactionCount", [WALLET, "pending"]),
                 ("eth_getBlockByNumber", ["latest", False]), ("eth_call", [call, "latest", {}]),
                 ("eth_getCode", [WALLET, "0x5"])])
    r.call("eth_getBalance", [WALLET, "latest"])
    assert wire.sent == [
        ("crawler_leaseSnapshot", [rpc.SNAPSHOT_LEASE_S]),
        ("eth_getBalance", [WALLET, PIN]),
        ("eth_call", [call, PIN]),
        ("eth_getStorageAt", [WALLET, "0x0", PIN]),
        ("eth_estimateGas", [call, "0x10"]),                       # by number: every node accepts it here
        ("eth_getTransactionCount", [WALLET, "pending"]),          # nonces stay "pending"
        ("eth_getBlockByNumber", ["latest", False]),               # not a state read
        ("eth_call", [call, "latest", {}]),                        # state overrides: left as sent
        ("eth_getCode", [WALLET, "0x5"]),                          # an explicit block: left as sent
        ("crawler_releaseSnapshot", [LEASE_ID]),
        ("eth_getBalance", [WALLET, "latest"]),                    # after the block: not pinned
    ]


def test_the_lease_is_released_when_the_operation_fails(wire):
    r = rpc.Rpc(LOCAL)
    with pytest.raises(RuntimeError), r.pinned():
        raise RuntimeError("refused")
    assert wire.sent[-1] == ("crawler_releaseSnapshot", [LEASE_ID])
    assert rpc._pin.get() is None


@pytest.mark.parametrize("lease", [None, {"lease": "short", "blockNumber": "0x10", "blockHash": BLOCK_HASH},
                                   {"lease": LEASE_ID, "blockNumber": "0x10"}])
def test_without_a_usable_lease_reads_go_as_before(monkeypatch, lease):
    w = Wire(lease=lease)
    monkeypatch.setattr(rpc.Rpc, "_post", lambda self, message: w.post(self, message))
    r = rpc.Rpc(LOCAL)
    with r.pinned() as got:
        assert got is None
        r.call("eth_getBalance", [WALLET, "latest"])
    assert w.sent[1:] == [("eth_getBalance", [WALLET, "latest"])]


def test_a_local_node_without_leases_is_asked_once(monkeypatch):
    """A plain local node (anvil) answers "method not found": it is not probed again on every operation."""
    w = Wire(lease=None)
    monkeypatch.setattr(rpc.Rpc, "_post", lambda self, message: w.post(self, message))
    for _ in range(3):
        with rpc.Rpc(LOCAL).pinned() as got:
            assert got is None
    assert [m for m, _ in w.sent] == ["crawler_leaseSnapshot"]
    # a malformed lease is not remembered: the handler may answer properly next time
    w2 = Wire(lease={"lease": "short", "blockNumber": "0x10", "blockHash": BLOCK_HASH})
    monkeypatch.setattr(rpc.Rpc, "_post", lambda self, message: w2.post(self, message))
    for _ in range(2):
        with rpc.Rpc(LOCAL + "/other").pinned():
            pass
    assert [m for m, _ in w2.sent] == ["crawler_leaseSnapshot"] * 2


def test_a_remote_rpc_is_never_asked_for_a_lease(wire):
    r = rpc.Rpc(REMOTE)
    with r.pinned() as got:
        assert got is None
        r.call("eth_getBalance", [WALLET, "latest"])
    assert wire.sent == [("eth_getBalance", [WALLET, "latest"])]


def test_the_outer_pin_holds_and_other_clients_are_not_pinned(wire):
    r, other = rpc.Rpc(LOCAL), rpc.Rpc("http://127.0.0.1:9999")
    with r.pinned():
        with r.pinned() as inner:
            assert inner is None
        other.call("eth_getBalance", [WALLET, "latest"])
        r.call("eth_getBalance", [WALLET, "latest"])
    assert [m for m, _ in wire.sent].count("crawler_leaseSnapshot") == 1
    assert ("eth_getBalance", [WALLET, "latest"]) in wire.sent
    assert ("eth_getBalance", [WALLET, PIN]) in wire.sent
