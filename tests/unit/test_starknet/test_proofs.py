"""Verified Starknet reads (starknet_wallet/proofs.py, anchor.py, verified.py) without a network.

Three kinds of checks:
  * real Sepolia data (data/sepolia_proof.json, public chain data recorded once): block hashes recomputed from
    headers of Starknet 0.14.0 and 0.14.4, a storage proof up to its block's state root whose balances equal what
    balanceOf returned at that block, a header chain, the Ethereum anchor read back from the recorded calls;
  * a Starknet trie built here independently of the verifier (binary / edge nodes, Pedersen): membership,
    absence, and every way of tampering with a proof is refused;
  * read_account end to end on a fake RPC serving a synthetic state and header chain: values, the link to the
    anchor, the link cache, and refusals.
"""
import copy
import json
import random
from pathlib import Path

import pytest

from starknet_py.hash.storage import get_storage_var_address
from starknet_py.hash.utils import pedersen_hash

from starknet_wallet import proofs, verified
from starknet_wallet.anchor import Anchor, AnchorError, read_anchor
from policy_wallet.rpc import RpcError

DATA = json.loads((Path(__file__).parent / "data" / "sepolia_proof.json").read_text())
H = 251


# ---------------------------------------------------------------- real Sepolia data
def test_block_hash_of_real_headers():
    for header in DATA["chain"] + [DATA["header_0_14_0"], DATA["l1"]["settled_header"]]:
        assert proofs.block_hash(header) == int(header["block_hash"], 16)
    assert DATA["header_0_14_0"]["starknet_version"] == "0.14.0"
    assert DATA["chain"][-1]["starknet_version"] == "0.14.4"


@pytest.mark.parametrize("field,value", [
    ("new_root", "0x1"), ("timestamp", 1), ("transaction_count", 0), ("l1_da_mode", "CALLDATA"),
    ("parent_hash", "0x2"), ("starknet_version", "0.14.5"), ("sequencer_address", "0x3"),
    ("receipt_commitment", "0x4")])
def test_a_changed_header_field_changes_the_hash(field, value):
    header = copy.deepcopy(DATA["chain"][-1])
    header[field] = value
    with pytest.raises(proofs.ProofError):
        proofs.checked_header(header)


def test_a_changed_gas_price_changes_the_hash():
    header = copy.deepcopy(DATA["chain"][-1])
    header["l2_gas_price"]["price_in_fri"] = "0x1"
    with pytest.raises(proofs.ProofError):
        proofs.checked_header(header)


def test_old_block_hash_scheme_refused():
    header = copy.deepcopy(DATA["chain"][-1])
    header["starknet_version"] = "0.13.3"
    with pytest.raises(proofs.ProofError, match="older block hash scheme"):
        proofs.block_hash(header)


def test_real_header_chain():
    chain = DATA["chain"]
    first = chain[0]
    number, h, root = proofs.verify_header_chain(chain, first["block_number"], int(first["block_hash"], 16))
    assert (number, h, root) == (chain[-1]["block_number"], int(chain[-1]["block_hash"], 16),
                                 int(chain[-1]["new_root"], 16))
    with pytest.raises(proofs.ProofError, match="not the block settled"):
        proofs.verify_header_chain(chain, first["block_number"], 5)
    with pytest.raises(proofs.ProofError, match="out of order"):
        proofs.verify_header_chain(chain[:1] + chain[2:], first["block_number"], int(first["block_hash"], 16))


def _real_contracts():
    return {int(a, 16): [int(k, 16) for k in DATA["keys"].get(a, [])] for a in DATA["proof_contracts"]}


def test_real_storage_proof_gives_the_balances_balance_of_returned():
    header = DATA["chain"][-1]
    _, h, root = proofs.checked_header(header)
    out = proofs.verify_storage_proof(DATA["proof"], root, h, _real_contracts())
    strk, eth, nothing = (int(a, 16) for a in DATA["proof_contracts"])
    for name in DATA["proof_contracts"][:2]:
        token, keys = int(name, 16), [int(k, 16) for k in DATA["keys"][name]]
        low, high = out[token].storage[keys[0]], out[token].storage[keys[1]]
        assert [low, high] == [int(v, 16) for v in DATA["balance_of"][name]] and low > 0
        assert out[token].deployed and out[token].class_hash
    assert out[strk].storage[int(DATA["absent_key"], 16)] == 0           # proven absent, not assumed
    assert out[nothing] == proofs.ProvedContract(False, 0, 0, {})          # no contract at 0x7: proven absent


def test_real_storage_proof_tampered():
    header = DATA["chain"][-1]
    _, h, root = proofs.checked_header(header)
    contracts = _real_contracts()
    with pytest.raises(proofs.ProofError, match="another block"):
        proofs.verify_storage_proof(DATA["proof"], root, h + 1, contracts)
    with pytest.raises(proofs.ProofError, match="state root"):
        proofs.verify_storage_proof(DATA["proof"], root + 1, h, contracts)
    bad = copy.deepcopy(DATA["proof"])
    bad["contracts_proof"]["contract_leaves_data"][0]["nonce"] = "0x5"
    with pytest.raises(proofs.ProofError, match="class, nonce or storage root"):
        proofs.verify_storage_proof(bad, root, h, contracts)
    bad = copy.deepcopy(DATA["proof"])
    node = bad["contracts_storage_proofs"][0][-1]["node"]
    key = "child" if "child" in node else "left"
    node[key] = hex(int(node[key], 16) ^ 1)
    with pytest.raises(proofs.ProofError, match="does not hash"):
        proofs.verify_storage_proof(bad, root, h, contracts)
    bad = copy.deepcopy(DATA["proof"])
    bad["contracts_storage_proofs"][0] = bad["contracts_storage_proofs"][0][:1]
    with pytest.raises(proofs.ProofError, match="does not cover"):
        proofs.verify_storage_proof(bad, root, h, contracts)
    bad = copy.deepcopy(DATA["proof"])
    bad["contracts_storage_proofs"].pop()
    with pytest.raises(proofs.ProofError, match="every contract"):
        proofs.verify_storage_proof(bad, root, h, contracts)


class FakeEth:
    """policy_wallet.rpc.Rpc's surface for read_anchor, answering from the recorded calls."""

    def __init__(self, chain_id="0xaa36a7", calls=None, lease=None, verified=0):
        self.chain_id, self.calls, self.lease, self.verified = chain_id, calls or DATA["l1"]["calls"], lease, verified
        self.sources = __import__("collections").Counter()
        self.asked = []

    def call(self, method, params):
        self.asked.append((method, params))
        if method == "eth_chainId":
            return self.chain_id
        if method == "eth_getBlockByNumber":
            assert params == ["finalized", False]
            return {"number": DATA["l1"]["ethereum_block"]}
        raise AssertionError(method)

    def pinned(self):
        import contextlib
        return contextlib.nullcontext(self.lease)

    def batch(self, calls):
        by_selector = {"0x35befa5d": "number", "0x9588eca2": "root", "0x382d83e3": "hash"}
        out = []
        for method, (req, block) in calls:
            assert method == "eth_call" and req["to"] == DATA["l1"]["core_contract"]
            self.asked.append((method, block))
            out.append(self.calls[by_selector[req["data"]]])
        self.sources["verified"] += self.verified
        return out


def test_anchor_from_recorded_core_contract_calls():
    eth = FakeEth()
    a = read_anchor(eth, "SN_SEPOLIA")
    settled = DATA["l1"]["settled_header"]
    assert a.block_number == settled["block_number"]
    assert a.block_hash == proofs.block_hash(settled) and a.state_root == int(settled["new_root"], 16)
    assert a.l1_block == int(DATA["l1"]["ethereum_block"], 16) and a.l1_verified is False
    assert [b for m, b in eth.asked if m == "eth_call"] == [DATA["l1"]["ethereum_block"]] * 3   # one Ethereum block


def test_anchor_through_a_handler_lease_reports_verified_answers():
    a = read_anchor(FakeEth(lease={"blockNumber": "0x10"}, verified=3), "SN_SEPOLIA")
    assert a.l1_verified and a.l1_block == 16
    assert read_anchor(FakeEth(lease={"blockNumber": "0x10"}, verified=2), "SN_SEPOLIA").l1_verified is False


def test_anchor_refusals():
    with pytest.raises(AnchorError, match="on chain 1, not 11155111"):
        read_anchor(FakeEth(chain_id="0x1"), "SN_SEPOLIA")
    with pytest.raises(AnchorError, match="no Starknet core contract"):
        read_anchor(FakeEth(), "SN_MAIN")
    with pytest.raises(AnchorError, match="malformed"):
        read_anchor(FakeEth(calls={"number": "0x1", "root": "0x2", "hash": "0x3"}), "SN_SEPOLIA")
    broken = dict(DATA["l1"]["calls"], root="0x" + "f" * 64)
    with pytest.raises(AnchorError, match="no settled"):
        read_anchor(FakeEth(calls=broken), "SN_SEPOLIA")

    class Down(FakeEth):
        def call(self, method, params):
            raise RpcError("connection refused", transport=True)
    with pytest.raises(AnchorError, match="Ethereum RPC"):
        read_anchor(Down(), "SN_SEPOLIA")


# ---------------------------------------------------------------- a trie built here
def _edge(child, path, length):
    h = (pedersen_hash(child, path) + length) % proofs.FIELD_PRIME
    return h, {"child": hex(child), "path": hex(path), "length": length}


def _build(items: dict[int, int], depth=0, out=None):
    """(root hash, node list) of a Starknet trie holding `items` (key -> nonzero value), built bottom-up."""
    out = [] if out is None else out
    if not items:
        return 0, out
    if depth == H:
        (v,) = items.values()
        return v, out
    keys = sorted(items)
    bits = lambda k: k >> (H - depth - 1) & 1   # noqa: E731
    if len(keys) == 1 or all(bits(k) == bits(keys[0]) for k in keys):
        # longest common prefix from `depth`
        length = 0
        while depth + length < H and len({k >> (H - depth - length - 1) & 1 for k in keys}) == 1:
            length += 1
        child, _ = _build(items, depth + length, out)
        path = keys[0] >> (H - depth - length) & ((1 << length) - 1)
        h, node = _edge(child, path, length)
        out.append({"node_hash": hex(h), "node": node})
        return h, out
    left, _ = _build({k: v for k, v in items.items() if not bits(k)}, depth + 1, out)
    right, _ = _build({k: v for k, v in items.items() if bits(k)}, depth + 1, out)
    h = pedersen_hash(left, right)
    out.append({"node_hash": hex(h), "node": {"left": hex(left), "right": hex(right)}})
    return h, out


@pytest.fixture(scope="module")
def trie():
    rng = random.Random(7)
    items = {rng.getrandbits(H): rng.getrandbits(250) | 1 for _ in range(40)}
    items[0] = 5
    items[(1 << H) - 1] = 6
    items[3] = 7                     # shares a long prefix with 0
    root, raw = _build(items)
    return items, root, raw


def test_membership_and_absence(trie):
    items, root, raw = trie
    nodes = proofs.nodes(raw)
    for k, v in items.items():
        assert proofs.prove(nodes, root, k) == v
    rng = random.Random(8)
    for _ in range(40):
        k = rng.getrandbits(H)
        assert proofs.prove(nodes, root, k) == items.get(k, 0)
    assert proofs.prove(nodes, root, 1) == 0 and proofs.prove(nodes, root, 2) == 0   # beside 0 and 3
    assert proofs.prove({}, 0, 12345) == 0                                              # empty trie


def test_a_proof_must_cover_the_key(trie):
    items, root, raw = trie
    k = next(iter(items))
    with pytest.raises(proofs.ProofError, match="does not cover"):
        proofs.prove(proofs.nodes(raw[:-1]), root, k)         # the root node left out
    with pytest.raises(proofs.ProofError, match="key out of range"):
        proofs.prove(proofs.nodes(raw), root, 1 << H)


def test_a_changed_value_does_not_reach_the_root(trie):
    items, root, raw = trie
    k = 3
    _, other = _build({**items, k: 99})
    # nodes of a trie where key 3 holds 99, but checked against the real root: the path leaves the proof
    with pytest.raises(proofs.ProofError, match="does not cover"):
        proofs.prove(proofs.nodes(other), root, k)


def test_malformed_nodes_refused():
    h, node = _edge(5, 1, 1)
    good = {"node_hash": hex(h), "node": node}
    assert proofs.nodes([good])
    for bad in ({"node_hash": hex(h + 1), "node": node},
                {"node_hash": hex(h), "node": dict(node, length=0)},
                {"node_hash": hex(h), "node": dict(node, length=252)},
                {"node_hash": hex(h), "node": dict(node, path="0x2")},      # path wider than its length
                {"node_hash": hex(h), "node": dict(node, extra=1)},
                {"node_hash": hex(h), "node": {"left": "5", "right": "0x1"}},
                {"node_hash": hex(h), "node": dict(node, length=True)},
                {"node_hash": hex(proofs.FIELD_PRIME), "node": node}):
        with pytest.raises(proofs.ProofError):
            proofs.nodes([bad])
    with pytest.raises(proofs.ProofError):
        proofs.nodes({"not": "a list"})


def test_an_edge_past_the_leaves_refused():
    # a binary node at depth 0 whose child is an edge of length 251 would end at depth 252
    leaf_edge_h, leaf_edge = _edge(9, 0, 251)
    h = pedersen_hash(leaf_edge_h, 1)
    nodes = proofs.nodes([{"node_hash": hex(h), "node": {"left": hex(leaf_edge_h), "right": "0x1"}},
                          {"node_hash": hex(leaf_edge_h), "node": leaf_edge}])
    with pytest.raises(proofs.ProofError, match="past the leaves"):
        proofs.prove(nodes, h, 0)


# ---------------------------------------------------------------- read_account on a fake RPC
ACCOUNT, STRK, ETH = 0xACC, 0x5791, 0xE7E
RECIPIENT, STRANGER = 0xB0B, 0xBAD
CLASS = 0x1CEB


def _state(values):
    """(contracts root, leaves, storage nodes per contract) of a synthetic state holding `values`."""
    leaves, storage = {}, {}
    for contract, slots in values.items():
        root, raw = _build({k: v for k, v in slots.items() if v})
        storage[contract] = (root, raw)
        leaves[contract] = proofs.contract_leaf(CLASS, root, 3)
    contracts_root, contracts_raw = _build(leaves)
    return contracts_root, contracts_raw, storage


def _account_values():
    s = get_storage_var_address
    acc = {s("owner"): 0x0A11CE, s("guardian"): 0x6A, s("session_key"): 0x5E55, s("session_expiry"): 1_900_000_000,
           s("paused"): 1, s("fee_per_tx"): 10 ** 17, s("fee_daily"): 10 ** 18, s("delay"): 3600, s("queued_len"): 2,
           s("token_per_tx", STRK): 5 * 10 ** 18, s("token_daily", STRK): 10 * 10 ** 18,
           s("token_per_tx", ETH): 7, s("token_daily", ETH) + 1: 1,            # ETH daily = 2**128 (high half)
           s("recipients", RECIPIENT): 1}
    bal = s("ERC20_balances", ACCOUNT)
    return {ACCOUNT: acc, STRK: {bal: 42 * 10 ** 18}, ETH: {bal: 3, bal + 1: 2}}


def _headers(n, first_number, last_root):
    """n linked synthetic headers; the last one carries `last_root`."""
    template = copy.deepcopy(DATA["chain"][-1])
    out, parent = [], 0x123
    for i in range(n):
        h = dict(copy.deepcopy(template), block_number=first_number + i, parent_hash=hex(parent),
                 new_root=hex(last_root if i == n - 1 else 0x400 + i), timestamp=1_800_000_000 + i)
        h["block_hash"] = hex(proofs.block_hash(h))
        parent = int(h["block_hash"], 16)
        out.append(h)
    return out


class FakeStarknet:
    def __init__(self, values=None, chain_len=6, first=1000, tamper=None):
        values = values or _account_values()
        croot, craw, storage = _state(values)
        self.classes_root = 0xC1A55
        self.headers = _headers(chain_len, first, proofs.state_root(croot, self.classes_root))
        self.croot, self.craw, self.storage, self.tamper = croot, craw, storage, tamper
        self.calls = []

    @property
    def tip(self):
        return self.headers[-1]

    def call(self, method, params):
        self.calls.append(method)
        if method == "starknet_getStorageProof":
            block, classes, addresses, keys = params
            assert block == "latest" and classes == []
            addrs = [int(a, 16) for a in addresses]
            leaves = []
            for a in addrs:
                root = self.storage[a][0] if a in self.storage else 0
                leaves.append({"class_hash": hex(CLASS if a in self.storage else 0), "nonce": "0x3" if a in
                               self.storage else "0x0", "storage_root": hex(root)})
            proof = {"classes_proof": [], "global_roots": {"contracts_tree_root": hex(self.croot),
                                                           "classes_tree_root": hex(self.classes_root),
                                                           "block_hash": self.tip["block_hash"]},
                     "contracts_proof": {"nodes": self.craw, "contract_leaves_data": leaves},
                     "contracts_storage_proofs": [self.storage[int(k["contract_address"], 16)][1]
                                                  if int(k["contract_address"], 16) in self.storage else []
                                                  for k in keys]}
            return self.tamper(proof) if self.tamper else proof
        if method == "starknet_getBlockWithTxHashes":
            (bid,) = params
            if "block_hash" in bid:
                return next(h for h in self.headers if h["block_hash"] == bid["block_hash"])
            return next(h for h in self.headers if h["block_number"] == bid["block_number"])
        raise AssertionError(method)

    def batch(self, calls):
        return [self.call(m, p) for m, p in calls]


def _anchor(fake, index=0, root=None):
    h = fake.headers[index]
    return Anchor(h["block_number"], int(h["new_root"], 16) if root is None else root, int(h["block_hash"], 16), 99,
                  False)


def test_read_account_values():
    fake = FakeStarknet()
    v = verified.read_account(fake, ACCOUNT, {"STRK": STRK, "ETH": ETH}, (RECIPIENT, STRANGER))
    assert (v.owner, v.guardian, v.session_key, v.session_expiry) == (0x0A11CE, 0x6A, 0x5E55, 1_900_000_000)
    assert v.paused and (v.fee_per_tx, v.fee_daily, v.delay, v.queued_count) == (10 ** 17, 10 ** 18, 3600, 2)
    assert v.tokens == {"STRK": {"per_tx": 5 * 10 ** 18, "daily": 10 * 10 ** 18, "balance": 42 * 10 ** 18},
                        "ETH": {"per_tx": 7, "daily": 1 << 128, "balance": 3 + (2 << 128)}}
    assert v.recipients == {RECIPIENT: True, STRANGER: False}
    assert v.deployed and v.class_hash == CLASS and v.nonce == 3
    assert v.block_number == fake.tip["block_number"] and v.anchored is None


def test_read_account_linked_to_the_anchor_and_cached():
    fake = FakeStarknet(chain_len=8)
    anchor = _anchor(fake, 0)
    linked = {}
    v = verified.read_account(fake, ACCOUNT, {"STRK": STRK}, (), anchor=anchor, linked=linked)
    assert v.anchored == anchor and linked == {"number": fake.tip["block_number"],
                                               "hash": int(fake.tip["block_hash"], 16)}
    first = fake.calls.count("starknet_getBlockWithTxHashes")
    assert first == 1 + 7                       # the proven block by hash, then the 7 headers from the anchor
    fake.calls.clear()
    verified.read_account(fake, ACCOUNT, {"STRK": STRK}, (), anchor=anchor, linked=linked)
    assert fake.calls.count("starknet_getBlockWithTxHashes") == 1   # linked already: nothing more fetched


def test_a_stale_cache_falls_back_to_the_anchor():
    fake = FakeStarknet(chain_len=5)
    linked = {"number": fake.headers[2]["block_number"], "hash": 0xDEAD}     # a block no longer in this chain
    verified.read_account(fake, ACCOUNT, {"STRK": STRK}, (), anchor=_anchor(fake, 0), linked=linked)
    assert linked["hash"] == int(fake.tip["block_hash"], 16)


def test_read_account_refusals():
    fake = FakeStarknet(chain_len=4)
    with pytest.raises(proofs.ProofError, match="settled on Ethereum"):
        verified.read_account(fake, ACCOUNT, {"STRK": STRK}, (),
                              anchor=Anchor(fake.headers[0]["block_number"], 0, 0x5, 1, False))
    with pytest.raises(proofs.ProofError, match="state root is not the one Ethereum records"):
        verified.read_account(fake, ACCOUNT, {"STRK": STRK}, (), anchor=_anchor(fake, 0, root=0x77))
    with pytest.raises(proofs.ProofError, match="older than"):
        verified.read_account(fake, ACCOUNT, {"STRK": STRK}, (),
                              anchor=Anchor(fake.tip["block_number"] + 1, 0, 0, 1, False))
    far = Anchor(fake.tip["block_number"] - verified.MAX_HEADERS - 1, 0, 0, 1, False)
    with pytest.raises(proofs.ProofError, match="blocks behind"):
        verified.read_account(fake, ACCOUNT, {"STRK": STRK}, (), anchor=far)

    def other_block(p):
        p["global_roots"]["block_hash"] = fake.headers[0]["block_hash"]
        return p
    with pytest.raises(proofs.ProofError, match="state root"):
        verified.read_account(FakeStarknet(tamper=other_block), ACCOUNT, {"STRK": STRK}, ())

    def lie(p):          # another nonce for the account: its leaf no longer hashes to the proven one
        p["contracts_proof"]["contract_leaves_data"][0]["nonce"] = "0x4"
        return p
    with pytest.raises(proofs.ProofError):
        verified.read_account(FakeStarknet(tamper=lie), ACCOUNT, {"STRK": STRK}, ())


def test_u256_halves_wider_than_128_bits_refused():
    values = _account_values()
    values[ACCOUNT][get_storage_var_address("token_per_tx", STRK)] = 1 << 128
    with pytest.raises(proofs.ProofError, match="128 bits"):
        verified.read_account(FakeStarknet(values), ACCOUNT, {"STRK": STRK}, ())


def test_no_contract_at_the_account():
    values = _account_values()
    values.pop(ACCOUNT)
    v = verified.read_account(FakeStarknet(values), ACCOUNT, {"STRK": STRK}, (RECIPIENT,))
    assert not v.deployed and v.owner == 0 and v.recipients == {RECIPIENT: False}
    assert v.tokens["STRK"]["balance"] == 42 * 10 ** 18
