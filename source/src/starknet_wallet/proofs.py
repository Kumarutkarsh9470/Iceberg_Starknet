"""Checking a Starknet RPC's answers instead of trusting them: storage proofs and block hashes (no network here).

A Starknet node answers starknet_getStorageProof with Merkle-Patricia paths from the global state root to a
contract's leaf (class hash, nonce, storage root) and from that storage root to each storage value. This module
recomputes every hash on those paths, the global state root from the two tree roots, and a block's hash from its
header, so a value is accepted only when it is bound to a block hash:

    state_root(contracts_root, classes_root)   Poseidon("STARKNET_STATE_V0", contracts root, classes root)
    contract_leaf(class_hash, storage_root, nonce)
    prove(nodes, root, key)                    the value at `key` under `root` (0 when the proof shows it absent)
    verify_storage_proof(proof, header, contracts)   every requested value, checked up to the header's state root
    block_hash(header)                         the hash a block header commits to (Starknet 0.13.4 and later)
    verify_header_chain(headers, trusted_hash) headers linked by parent hash down to a block hash trusted already

What a block hash is trusted from is the caller's choice (starknet_wallet/verified.py): the Starknet core contract on
Ethereum records the hash of the last block settled there. A header's commitments to its transactions, events,
receipts and state diff are hashed as given: they are not needed to bind the state root, which the hash covers.
Any mismatch raises ProofError; nothing is repaired or guessed.
"""
from __future__ import annotations

# TUNABLE PARAMETERS
TREE_HEIGHT = 251                    # Starknet's contract, storage and class tries
MIN_BLOCK_HASH_VERSION = (0, 13, 4)  # the block hash scheme implemented here (STARKNET_BLOCK_HASH1); older refused

from dataclasses import dataclass

from poseidon_py.poseidon_hash import poseidon_hash_many
from starknet_py.cairo.felt import encode_shortstring
from starknet_py.hash.utils import pedersen_hash

FIELD_PRIME = 2 ** 251 + 17 * 2 ** 192 + 1
STATE_V0 = encode_shortstring("STARKNET_STATE_V0")
BLOCK_HASH1 = encode_shortstring("STARKNET_BLOCK_HASH1")
GAS_PRICES0 = encode_shortstring("STARKNET_GAS_PRICES0")
DA_BLOB_FLAG = 1 << 63               # the top bit of byte 24 of the concatenated counts (L1 data in blobs)


class ProofError(ValueError):
    """The RPC's answer does not check out (or is not in a form that can be checked)."""


def felt(v: object, what: str) -> int:
    """A field element given as a 0x hex string (the RPC's form), or ProofError."""
    if isinstance(v, bool) or not isinstance(v, str) or not v.startswith("0x"):
        raise ProofError(f"{what} is not a hex field element")
    try:
        n = int(v, 16)
    except ValueError:
        raise ProofError(f"{what} is not a hex field element") from None
    if not 0 <= n < FIELD_PRIME:
        raise ProofError(f"{what} is out of the field")
    return n


def _uint(v: object, what: str, bits: int = 64) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < 1 << bits:
        raise ProofError(f"{what} is not an unsigned integer")
    return v


def state_root(contracts_root: int, classes_root: int) -> int:
    """The global state root a block header carries. (Starknet uses the contracts root alone only while there are no
    Cairo 1 classes, which is never the case on the networks this wallet supports.)"""
    return poseidon_hash_many([STATE_V0, contracts_root, classes_root])


def contract_leaf(class_hash: int, storage_root: int, nonce: int) -> int:
    """A contract's leaf in the contracts trie (contract state hash, version 0)."""
    return pedersen_hash(pedersen_hash(pedersen_hash(class_hash, storage_root), nonce), 0)


def _node(raw: object) -> tuple[int, dict]:
    """(hash, node) of one NODE_HASH_TO_NODE_MAPPING entry, after recomputing the hash from the node itself."""
    if not isinstance(raw, dict) or not isinstance(raw.get("node"), dict):
        raise ProofError("malformed proof node")
    n = raw["node"]
    if set(n) == {"left", "right"}:
        node = {"left": felt(n["left"], "proof node"), "right": felt(n["right"], "proof node")}
        h = pedersen_hash(node["left"], node["right"])
    elif set(n) == {"child", "path", "length"}:
        length = _uint(n["length"], "edge length", 16)
        node = {"child": felt(n["child"], "proof node"), "path": felt(n["path"], "edge path"), "length": length}
        if not 1 <= length <= TREE_HEIGHT or node["path"] >> length:
            raise ProofError("malformed edge node")
        h = (pedersen_hash(node["child"], node["path"]) + length) % FIELD_PRIME
    else:
        raise ProofError("malformed proof node")
    if felt(raw.get("node_hash"), "proof node hash") != h:
        raise ProofError("a proof node does not hash to its stated hash")
    return h, node


def nodes(raw: object) -> dict[int, dict]:
    """A proof's node list, each node checked against its own hash, by hash."""
    if not isinstance(raw, list):
        raise ProofError("malformed proof node list")
    return dict(_node(r) for r in raw)


def prove(trie: dict[int, dict], root: int, key: int) -> int:
    """The value stored at `key` in the trie whose root hash is `root`, from checked nodes (nodes()). 0 when the
    proof shows the key absent (an edge leaving its path, or an empty trie). ProofError when a node on the way is
    missing: the proof does not cover the key."""
    if not 0 <= key < 1 << TREE_HEIGHT:
        raise ProofError("key out of range")
    if root == 0:
        return 0
    cur, depth = root, 0
    while depth < TREE_HEIGHT:
        node = trie.get(cur)
        if node is None:
            raise ProofError("the proof does not cover a requested key")
        if "left" in node:
            bit = key >> (TREE_HEIGHT - 1 - depth) & 1
            cur, depth = node["right"] if bit else node["left"], depth + 1
            continue
        length = node["length"]
        if depth + length > TREE_HEIGHT:
            raise ProofError("an edge node runs past the leaves")
        if key >> (TREE_HEIGHT - depth - length) & ((1 << length) - 1) != node["path"]:
            return 0
        cur, depth = node["child"], depth + length
    return cur


@dataclass(frozen=True)
class ProvedContract:
    deployed: bool
    class_hash: int
    nonce: int
    storage: dict[int, int]        # requested key -> value (0 when absent)


def verify_storage_proof(proof: object, header_root: int, header_hash: int,
                         contracts: dict[int, list[int]]) -> dict[int, ProvedContract]:
    """Every value asked for, from a starknet_getStorageProof answer requested with `contracts` (address -> storage
    keys, in this order, as contract_addresses and contracts_storage_keys), checked up to `header_root`, the state root
    of the block whose (already checked) hash is `header_hash`."""
    if not isinstance(proof, dict):
        raise ProofError("malformed storage proof")
    roots = proof.get("global_roots")
    cp = proof.get("contracts_proof")
    if not isinstance(roots, dict) or not isinstance(cp, dict):
        raise ProofError("malformed storage proof")
    if felt(roots.get("block_hash"), "proof block hash") != header_hash:
        raise ProofError("the proof is for another block")
    contracts_root = felt(roots.get("contracts_tree_root"), "contracts root")
    if state_root(contracts_root, felt(roots.get("classes_tree_root"), "classes root")) != header_root:
        raise ProofError("the proof's roots do not give the block's state root")
    trie = nodes(cp.get("nodes"))
    leaves, storage = cp.get("contract_leaves_data"), proof.get("contracts_storage_proofs")
    addresses = list(contracts)
    if (not isinstance(leaves, list) or len(leaves) != len(addresses) or not isinstance(storage, list)
            or len(storage) != len(addresses)):
        raise ProofError("the proof does not answer every contract asked for")
    out = {}
    for address, data, raw_storage in zip(addresses, leaves, storage):
        leaf = prove(trie, contracts_root, address)
        if leaf == 0:
            out[address] = ProvedContract(False, 0, 0, {k: 0 for k in contracts[address]})
            continue
        if not isinstance(data, dict):
            raise ProofError("malformed contract leaf data")
        class_hash, nonce = felt(data.get("class_hash"), "class hash"), felt(data.get("nonce"), "nonce")
        root = felt(data.get("storage_root"), "storage root")
        if contract_leaf(class_hash, root, nonce) != leaf:
            raise ProofError("a contract's class, nonce or storage root does not match the state")
        storage_trie = nodes(raw_storage)
        out[address] = ProvedContract(True, class_hash, nonce,
                                      {k: prove(storage_trie, root, k) for k in contracts[address]})
    return out


def _version(text: object) -> tuple[int, ...]:
    if not isinstance(text, str):
        raise ProofError("block has no Starknet version")
    try:
        parts = tuple(int(p) for p in text.split("."))
    except ValueError:
        raise ProofError(f"unreadable Starknet version {text!r}") from None
    if parts < MIN_BLOCK_HASH_VERSION:
        raise ProofError(f"blocks of Starknet {text} use an older block hash scheme, not checked here")
    return parts


def _price(header: dict, name: str) -> tuple[int, int]:
    p = header.get(name)
    if not isinstance(p, dict):
        raise ProofError(f"block header has no {name}")
    return felt(p.get("price_in_wei"), name), felt(p.get("price_in_fri"), name)


def block_hash(header: object) -> int:
    """The hash of a block from its header (starknet_getBlockWithTxHashes / BLOCK_HEADER of RPC 0.10), as the
    sequencer computes it from Starknet 0.13.4 on (starknet_api block_hash_calculator, STARKNET_BLOCK_HASH1)."""
    if not isinstance(header, dict):
        raise ProofError("malformed block header")
    _version(header.get("starknet_version"))
    da = header.get("l1_da_mode")
    if da not in ("BLOB", "CALLDATA"):
        raise ProofError("block header has no L1 data mode")
    counts = (_uint(header.get("transaction_count"), "transaction count") << 192
              | _uint(header.get("event_count"), "event count") << 128
              | _uint(header.get("state_diff_length"), "state diff length") << 64
              | (DA_BLOB_FLAG if da == "BLOB" else 0))
    gas = poseidon_hash_many([GAS_PRICES0, *_price(header, "l1_gas_price"), *_price(header, "l1_data_gas_price"),
                              *_price(header, "l2_gas_price")])
    return poseidon_hash_many([
        BLOCK_HASH1, _uint(header.get("block_number"), "block number"), felt(header.get("new_root"), "state root"),
        felt(header.get("sequencer_address"), "sequencer"), _uint(header.get("timestamp"), "timestamp"), counts,
        felt(header.get("state_diff_commitment"), "state diff commitment"),
        felt(header.get("transaction_commitment"), "transaction commitment"),
        felt(header.get("event_commitment"), "event commitment"),
        felt(header.get("receipt_commitment"), "receipt commitment"), gas,
        encode_shortstring(header["starknet_version"]), 0, felt(header.get("parent_hash"), "parent hash")])


def checked_header(header: object) -> tuple[int, int, int]:
    """(block number, block hash, state root) of a header whose stated hash is the hash of its fields."""
    h = block_hash(header)
    if felt(header.get("block_hash"), "block hash") != h:
        raise ProofError("a block header does not hash to its block hash")
    return header["block_number"], h, felt(header["new_root"], "state root")


def verify_header_chain(headers: list, trusted_number: int, trusted_hash: int) -> tuple[int, int, int]:
    """Headers of blocks trusted_number, trusted_number + 1, ... in order: the first must hash to `trusted_hash`,
    each next one name the previous one's hash as its parent. Returns (number, hash, state root) of the last."""
    if not headers:
        raise ProofError("no block headers")
    prev = None
    for i, header in enumerate(headers):
        number, h, root = checked_header(header)
        if number != trusted_number + i:
            raise ProofError("block headers out of order")
        if prev is None:
            if h != trusted_hash:
                raise ProofError(f"block {number} is not the block settled on Ethereum")
        elif felt(header.get("parent_hash"), "parent hash") != prev:
            raise ProofError(f"block {number} does not follow block {number - 1}")
        prev = h
    return number, prev, root
