"""Verified reads of an IcebergAccount: its rules and balances from storage proofs, not from the RPC's word.

    read_account(rpc, account, tokens, recipients, anchor=None) -> VerifiedAccount

1. starknet_getStorageProof at the RPC's latest block for the account's storage slots (owner, guardian, session,
   paused, fee caps, delay, queued count, each token's limits, each recipient's allowlist entry) and each token's
   ERC20_balances entry of the account. A node serves proofs for recent blocks only.
2. That block's header: its hash recomputed from its fields; the proof's roots must give its state root
   (starknet_wallet/proofs.py).
3. With an anchor (starknet_wallet/anchor.py: the block settled on Ethereum, read through an Ethereum RPC), every
   header from the settled block up to that block, linked by parent hashes from the settled block's hash. The values
   are then bound to what Ethereum records, not to the Starknet RPC. Without one, they are bound only to a block hash
   the same RPC named: consistent, but that RPC could have made the whole block up.
   A block linked once is a link for later checks (`linked`): only the headers after it are fetched again.

The storage layout is the contract's (source/contracts-starknet/src/account.cairo, struct Storage): a plain variable
at sn_keccak(name), a map entry at pedersen(sn_keccak(name), key), a u256 in two slots (low, then high).
"""
from __future__ import annotations

# TUNABLE PARAMETERS
MAX_HEADERS = 20000         # headers linked in one check (~3 min); Sepolia settles on Ethereum every few hours
HEADER_BATCH = 100          # headers per JSON-RPC batch request
BALANCES_VAR = "ERC20_balances"   # STRK and ETH on Starknet (OpenZeppelin ERC-20 storage); checked on Sepolia
PROOF_BLOCK = "latest"

from dataclasses import dataclass

from starknet_py.hash.storage import get_storage_var_address

from . import proofs

ACCOUNT_VARS = ("owner", "guardian", "session_key", "session_expiry", "paused", "fee_per_tx", "fee_daily", "delay",
                "queued_len")


def slot(name: str, *keys: int) -> int:
    return get_storage_var_address(name, *keys)


@dataclass(frozen=True)
class VerifiedAccount:
    block_number: int
    block_hash: int
    timestamp: int
    deployed: bool
    class_hash: int
    nonce: int
    owner: int
    guardian: int
    session_key: int
    session_expiry: int
    paused: bool
    fee_per_tx: int
    fee_daily: int
    delay: int
    queued_count: int
    tokens: dict                 # label -> {"per_tx", "daily", "balance"} (base units)
    recipients: dict             # recipient -> allowed
    anchored: object             # anchor.Anchor the block was linked to, or None


def _layout(account: int, tokens: dict[str, int], recipients: tuple[int, ...]) -> dict[int, list[int]]:
    keys = [slot(v) for v in ACCOUNT_VARS]
    for t in tokens.values():
        keys += [slot("token_per_tx", t), slot("token_per_tx", t) + 1, slot("token_daily", t), slot("token_daily", t) + 1]
    keys += [slot("recipients", r) for r in recipients]
    contracts = {account: keys}
    for t in tokens.values():
        b = slot(BALANCES_VAR, account)
        contracts.setdefault(t, []).extend([b, b + 1])
    return contracts


def _u256(storage: dict[int, int], base: int) -> int:
    low, high = storage[base], storage[base + 1]
    if low >> 128 or high >> 128:
        raise proofs.ProofError("a u256 slot holds more than 128 bits")
    return low + (high << 128)


def _header(rpc, block_id) -> dict:
    h = rpc.call("starknet_getBlockWithTxHashes", [block_id])
    if not isinstance(h, dict):
        raise proofs.ProofError("the RPC sent a malformed block")
    return h


def _headers(rpc, first: int, last: int) -> list[dict]:
    out = []
    for start in range(first, last + 1, HEADER_BATCH):
        numbers = range(start, min(last, start + HEADER_BATCH - 1) + 1)
        for n, r in zip(numbers, rpc.batch([("starknet_getBlockWithTxHashes", [{"block_number": n}])
                                            for n in numbers])):
            if isinstance(r, Exception):
                raise r
            if not isinstance(r, dict):
                raise proofs.ProofError(f"the RPC sent a malformed block {n}")
            out.append(r)
    return out


def _link(rpc, trusted_number: int, trusted_hash: int, header: dict) -> list[dict]:
    """The headers from the trusted block to `header` (checked already), each linked to the one before."""
    number = header["block_number"]
    if number - trusted_number > MAX_HEADERS:
        raise proofs.ProofError(f"the block settled on Ethereum is {number - trusted_number} blocks behind "
                                f"(more than {MAX_HEADERS}): not linked")
    chain = (_headers(rpc, trusted_number, number - 1) if number > trusted_number else []) + [header]
    proofs.verify_header_chain(chain, trusted_number, trusted_hash)
    return chain


def read_account(rpc, account: int, tokens: dict[str, int], recipients: tuple[int, ...] = (),
                 anchor=None, linked: dict | None = None) -> VerifiedAccount:
    """The account's rules and its balance of each of `tokens` (label -> token address) from a storage proof, checked
    as the module docstring says. Raises proofs.ProofError when anything does not check out, StarknetRpcError when the
    RPC fails or serves no proof.

    `linked` (the caller keeps it, one per network): {"number", "hash"} of the newest block already linked to an
    anchor of this network, updated here after each linked check. A link from it is used when it is at or after the
    anchor's block; when it fails (the RPC no longer has that block in its chain) the check links from the anchor."""
    contracts = _layout(account, tokens, recipients)
    addresses = list(contracts)
    proof = rpc.call("starknet_getStorageProof", [
        PROOF_BLOCK, [], [hex(a) for a in addresses],
        [{"contract_address": hex(a), "storage_keys": [hex(k) for k in ks]} for a, ks in contracts.items()]])
    if not isinstance(proof, dict) or not isinstance(proof.get("global_roots"), dict):
        raise proofs.ProofError("malformed storage proof")
    claimed = proofs.felt(proof["global_roots"].get("block_hash"), "proof block hash")
    header = _header(rpc, {"block_hash": hex(claimed)})
    number, block_hash, root = proofs.checked_header(header)
    if block_hash != claimed:
        raise proofs.ProofError("the RPC sent the header of another block")
    if anchor is not None:
        if number < anchor.block_number:
            raise proofs.ProofError("the proven block is older than the block settled on Ethereum")
        start = None
        if linked and anchor.block_number <= linked.get("number", -1) <= number:
            try:
                _link(rpc, linked["number"], linked["hash"], header)
                start = linked["number"]
            except proofs.ProofError:
                start = None
        if start is None:
            chain = _link(rpc, anchor.block_number, anchor.block_hash, header)
            if proofs.checked_header(chain[0])[2] != anchor.state_root:
                raise proofs.ProofError("the settled block's state root is not the one Ethereum records")
        if linked is not None:
            linked.update(number=number, hash=block_hash)
    proved = proofs.verify_storage_proof(proof, root, block_hash, contracts)
    mine = proved[account]
    s = mine.storage
    v = {name: s[slot(name)] for name in ACCOUNT_VARS}
    token_rows = {}
    for label, t in tokens.items():
        b = slot(BALANCES_VAR, account)
        token_rows[label] = {"per_tx": _u256(s, slot("token_per_tx", t)), "daily": _u256(s, slot("token_daily", t)),
                             "balance": _u256(proved[t].storage, b) if proved[t].deployed else 0}
    return VerifiedAccount(
        block_number=number, block_hash=block_hash, timestamp=header["timestamp"], deployed=mine.deployed,
        class_hash=mine.class_hash, nonce=mine.nonce, owner=v["owner"], guardian=v["guardian"],
        session_key=v["session_key"], session_expiry=v["session_expiry"], paused=bool(v["paused"]),
        fee_per_tx=v["fee_per_tx"], fee_daily=v["fee_daily"], delay=v["delay"], queued_count=v["queued_len"],
        tokens=token_rows, recipients={r: bool(s[slot("recipients", r)]) for r in recipients}, anchored=anchor)

