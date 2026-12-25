"""The Starknet block settled on Ethereum: the trust anchor of verified reads (starknet_wallet/verified.py).

The Starknet core contract on Ethereum stores, for the last block whose state update was proven there, its number,
its global state root and its block hash. They are read here through an Ethereum JSON-RPC (policy_wallet.rpc.Rpc),
all three at one Ethereum block:

  * a plain provider: at its "finalized" block, resolved to a number first. The answer is that provider's word, but
    from another operator than the Starknet RPC (the caller says when both URLs are of one provider): a Starknet RPC
    alone can then no longer change what the wallet reads;
  * a local Iceberg RPC Handler (its own project, run separately): at the block it leases, answered from its
    light-client-verified state when its source header says "verified" for all three reads (reported as is).
"""
from __future__ import annotations

# TUNABLE PARAMETERS
# Starknet chain id (short string) -> (Ethereum chain id, Starknet core contract on that Ethereum network)
CORE_CONTRACTS = {"SN_SEPOLIA": (11155111, "0xE2Bb56ee936fd6433DC0F6e7e3b8365C906AA057")}
SELECTORS = {"number": "0x35befa5d", "root": "0x9588eca2", "hash": "0x382d83e3"}  # stateBlockNumber/Root/Hash()

import collections
from dataclasses import dataclass

from policy_wallet.rpc import RpcError

from .proofs import FIELD_PRIME


class AnchorError(Exception):
    """The settled block could not be read, or the Ethereum RPC is not the right network."""


@dataclass(frozen=True)
class Anchor:
    block_number: int        # Starknet block settled on Ethereum
    state_root: int
    block_hash: int
    l1_block: int            # the Ethereum block these were read at
    l1_verified: bool        # all three answered from a local RPC Handler's light-client-verified state


def _word(v: object) -> int:
    if not isinstance(v, str) or not v.startswith("0x") or len(v) != 66:
        raise AnchorError("the Ethereum RPC sent a malformed call result")
    return int(v, 16)


def read_anchor(eth, starknet_chain: str) -> Anchor:
    """The settled block for the Starknet network `starknet_chain` ("SN_SEPOLIA"), read through `eth`
    (policy_wallet.rpc.Rpc)."""
    if starknet_chain not in CORE_CONTRACTS:
        raise AnchorError(f"no Starknet core contract is known for {starknet_chain}")
    eth_chain, core = CORE_CONTRACTS[starknet_chain]
    try:
        got = int(eth.call("eth_chainId", []), 16)
        if got != eth_chain:
            raise AnchorError(f"the Ethereum RPC is on chain {got}, not {eth_chain}")
        with eth.pinned() as lease:
            if lease:
                block, l1_block = "latest", int(lease["blockNumber"], 16)
            else:
                head = eth.call("eth_getBlockByNumber", ["finalized", False])
                if not isinstance(head, dict) or not isinstance(head.get("number"), str):
                    raise AnchorError("the Ethereum RPC sent a malformed block")
                block = head["number"]
                l1_block = int(block, 16)
            before = collections.Counter(eth.sources)
            out = eth.batch([("eth_call", [{"to": core, "data": SELECTORS[k]}, block]) for k in ("number", "root",
                                                                                                "hash")])
            verified = (eth.sources - before)["verified"] == len(out)
    except RpcError as e:
        raise AnchorError(f"Ethereum RPC: {e}") from None
    except (TypeError, ValueError, KeyError):
        raise AnchorError("the Ethereum RPC sent a malformed reply") from None
    for r in out:
        if isinstance(r, RpcError):
            raise AnchorError(f"Ethereum RPC: {r}")
    number, root, block_hash = (_word(r) for r in out)
    if number >= 1 << 64 or root >= FIELD_PRIME or block_hash >= FIELD_PRIME:
        raise AnchorError("the core contract holds no settled Starknet block")
    return Anchor(number, root, block_hash, l1_block, verified)
