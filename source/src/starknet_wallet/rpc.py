"""Starknet JSON-RPC client for the session signer.

It reuses the Ethereum client's transport (policy_wallet.rpc.Rpc): one kept-alive connection, retries only when the
request certainly did not reach the node, rate-limit backoff, and the record of every request a payment made (the
run record shows what the RPC operator was told). Only the methods differ. A remote RPC sees the account address,
the session public key and every signed transaction, as on Ethereum.

Errors keep the node's structured data (Starknet puts the revert reason there), so the signer can say which of the
account's rules refused a transaction.
"""
from __future__ import annotations

# TUNABLE PARAMETERS
NONCE_BLOCKS = ("pre_confirmed", "latest")   # nonce read from the first block id the node accepts (RPC 0.9+ / older)
TX_NOT_FOUND = 29                            # Starknet RPC error: TXN_HASH_NOT_FOUND

import json

from starknet_py.hash.selector import get_selector_from_name

from policy_wallet.rpc import Rpc, RpcError

ICEBERG_PREFIX = "Iceberg: "


class StarknetRpcError(RpcError):
    """An RpcError whose `data` is the node's error data as JSON text (or None)."""

    @property
    def revert(self) -> str | None:
        """The IcebergAccount or token error in the node's reply ("Iceberg: daily limit", "u256_sub Overflow" ...),
        or None when the reply names none."""
        return revert_reason(f"{self} {self.data or ''}")


def revert_reason(text: str) -> str | None:
    """The first account error ("Iceberg: ...") in a node's message, else an ERC-20 one, else None."""
    i = text.find(ICEBERG_PREFIX)
    if i >= 0:
        end = i + len(ICEBERG_PREFIX)
        while end < len(text) and (text[end].isalnum() or text[end] in " -_"):
            end += 1
        return text[i:end].strip()
    for marker in ("ERC20: insufficient balance", "u256_sub Overflow"):
        if marker in text:
            return marker
    return None


def _hex(v: int) -> str:
    return hex(v)


class StarknetRpc(Rpc):
    @staticmethod
    def _unwrap(payload):
        if not isinstance(payload, dict):
            raise StarknetRpcError("RPC sent a malformed reply", transport=True)
        if "error" in payload:
            err = payload["error"] or {}
            if not isinstance(err, dict):
                raise StarknetRpcError(str(err))
            data = err.get("data")
            code = err.get("code")
            raise StarknetRpcError(str(err.get("message", "RPC error")),
                                   json.dumps(data, sort_keys=True) if data is not None else None,
                                   code=code if isinstance(code, int) and not isinstance(code, bool) else None)
        return payload.get("result")

    def call(self, method: str, params: list):
        try:
            return super().call(method, params)
        except StarknetRpcError:
            raise
        except RpcError as e:   # raised by the transport: same flags, Starknet type
            raise StarknetRpcError(str(e), e.data, transport=e.transport, unreached=e.unreached, code=e.code) from None

    def batch(self, calls: list[tuple[str, list]]) -> list:
        return [StarknetRpcError(str(r), r.data, transport=r.transport, unreached=r.unreached, code=r.code)
                if isinstance(r, RpcError) and not isinstance(r, StarknetRpcError) else r
                for r in super().batch(calls)]

    # ---- reads ----
    def chain_id(self) -> int:
        return int(self.call("starknet_chainId", []), 16)

    @staticmethod
    def view_req(contract: int, function: str, *calldata: int, block="latest") -> tuple[str, list]:
        """`block`: a block id ("latest", {"block_number": n}); every read of one view can name the same block."""
        return ("starknet_call", [{"contract_address": _hex(contract),
                                   "entry_point_selector": _hex(get_selector_from_name(function)),
                                   "calldata": [_hex(v) for v in calldata]}, block])

    @staticmethod
    def decode_view(out) -> list[int]:
        if not isinstance(out, list):
            raise StarknetRpcError("RPC sent a malformed call result", transport=True)
        try:
            return [int(v, 16) for v in out]
        except (TypeError, ValueError):
            raise StarknetRpcError("RPC sent a malformed call result", transport=True) from None

    def view(self, contract: int, function: str, *calldata: int, block="latest") -> list[int]:
        return self.decode_view(self.call(*self.view_req(contract, function, *calldata, block=block)))

    def views(self, *reads: tuple, block="latest") -> list[list[int]]:
        """Several (contract, function, *calldata) reads in ONE HTTP request, all at `block`; the first error is
        raised."""
        out = []
        for r in self.batch([self.view_req(*read, block=block) for read in reads]):
            if isinstance(r, RpcError):
                raise r
            out.append(self.decode_view(r))
        return out

    def nonce(self, address: int) -> int:
        last = None
        for block in NONCE_BLOCKS:
            try:
                return int(self.call("starknet_getNonce", [block, _hex(address)]), 16)
            except StarknetRpcError as e:
                if e.transport or e.unreached:
                    raise
                last = e
        raise last

    def latest_block(self) -> dict:
        block = self.call("starknet_getBlockWithTxHashes", ["latest"])
        if not isinstance(block, dict) or "timestamp" not in block:
            raise StarknetRpcError("RPC sent a malformed block", transport=True)
        return block

    def estimate_invoke(self, tx: dict, *, skip_validate: bool) -> dict:
        """The node's fee estimate for one broadcast-form invoke (version 0x1000...3: a query, never executable)."""
        out = self.call("starknet_estimateFee", [[tx], ["SKIP_VALIDATE"] if skip_validate else [], "latest"])
        if not isinstance(out, list) or len(out) != 1 or not isinstance(out[0], dict):
            raise StarknetRpcError("RPC sent a malformed fee estimate", transport=True)
        return out[0]

    # ---- writes and outcomes ----
    def add_invoke(self, tx: dict) -> str:
        out = self.call("starknet_addInvokeTransaction", [tx])
        if not isinstance(out, dict) or not isinstance(out.get("transaction_hash"), str):
            raise StarknetRpcError("RPC did not return a transaction hash", transport=True)
        return out["transaction_hash"]

    def receipts(self, tx_hashes: list[str]) -> list:
        """Each hash's receipt (dict), None when the node does not know it, or the StarknetRpcError for it."""
        out = []
        for r in self.batch([("starknet_getTransactionReceipt", [h]) for h in tx_hashes]):
            if isinstance(r, RpcError) and r.code == TX_NOT_FOUND:
                out.append(None)
            else:
                out.append(r)
        return out
