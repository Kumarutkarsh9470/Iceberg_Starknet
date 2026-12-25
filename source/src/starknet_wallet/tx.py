"""Version 3 invoke transactions from an IcebergAccount: build, fee bounds, hash, sign, serialize.

Everything the hash covers is in the PreparedTx: account, nonce, calldata, resource bounds, tip, chain id. The
signer shows those on the approval card, recomputes the hash from them at approval time and signs only that hash.

Fees are paid by the account itself, in STRK (fri). The account counts the transaction's whole fee bound
(sum of max_amount * max_price_per_unit over the three resources, plus tip * L2 max amount) against its fee caps in
__validate__, so the bound must fit under the per-transaction cap and what is left of the daily cap.
"""
from __future__ import annotations

# TUNABLE PARAMETERS
AMOUNT_MARGIN_PCT = 150        # resource amounts: the node's estimate + 50 % (execution can differ slightly by block)
PRICE_MARGIN_PCT = 200         # resource prices: 2x the estimate's price (prices move between estimate and inclusion)
VALIDATE_L2_GAS = 1_200_000    # L2 gas added for __validate__ when the estimate skipped it (no key at prepare time).
                               # starknet-devnet 0.12, 2026-12-25, an account's first session transfer: validation
                               # added 1,002,000 (2,817,120 skipped -> 3,819,120 validated); this keeps ~20 % headroom
VALIDATE_L1_DATA_GAS = 128     # L1 data gas added for the same reason: __validate__ writes the fee counter. Measured
                               # +96 (384 -> 480) in the same run
TIP = 0                        # priority tip per L2 gas unit
QUERY_BIT = 1 << 128           # version offset of a fee-estimate-only ("query") transaction

from dataclasses import dataclass

from starknet_py.hash.utils import message_signature, verify_message_signature
from starknet_py.net.client_models import ResourceBounds, ResourceBoundsMapping
from starknet_py.net.models.transaction import InvokeV3
from starknet_py.net.schemas.broadcasted_txn import BroadcastedTransactionSchema

RESOURCES = ("l1_gas", "l1_data_gas", "l2_gas")


class TxError(ValueError):
    pass


@dataclass(frozen=True)
class Bounds:
    """(max_amount, max_price_per_unit) per resource, integers."""
    l1_gas: tuple[int, int]
    l1_data_gas: tuple[int, int]
    l2_gas: tuple[int, int]

    def max_fee(self, tip: int = TIP) -> int:
        """What IcebergAccount counts against its fee caps (account.cairo max_fee)."""
        return sum(a * p for a, p in (self.l1_gas, self.l1_data_gas, self.l2_gas)) + tip * self.l2_gas[0]

    def mapping(self) -> ResourceBoundsMapping:
        return ResourceBoundsMapping(**{r: ResourceBounds(*getattr(self, r)) for r in RESOURCES})

    def to_json(self) -> dict:
        return {r: {"max_amount": str(getattr(self, r)[0]), "max_price_per_unit": str(getattr(self, r)[1])}
                for r in RESOURCES}


def bounds_from_estimate(est: dict, *, validated: bool) -> Bounds:
    """Bounds from a starknet_estimateFee result. `validated` False: the estimate skipped __validate__, so its L2
    gas is raised by VALIDATE_L2_GAS first."""
    try:
        consumed = {r: int(est[f"{r}_consumed"], 16) for r in RESOURCES}
        price = {"l1_gas": int(est["l1_gas_price"], 16), "l1_data_gas": int(est["l1_data_gas_price"], 16),
                 "l2_gas": int(est["l2_gas_price"], 16)}
    except (KeyError, TypeError, ValueError):
        raise TxError("the node's fee estimate is malformed") from None
    if not validated:
        consumed["l2_gas"] += VALIDATE_L2_GAS
        consumed["l1_data_gas"] += VALIDATE_L1_DATA_GAS
    return Bounds(*((consumed[r] * AMOUNT_MARGIN_PCT // 100, price[r] * PRICE_MARGIN_PCT // 100) for r in RESOURCES))


def _invoke(account: int, nonce: int, calldata: list[int], bounds: Bounds, tip: int, signature: list[int],
            query: bool) -> InvokeV3:
    return InvokeV3(version=(QUERY_BIT + 3) if query else 3, signature=list(signature), nonce=nonce,
                    resource_bounds=bounds.mapping(), tip=tip, calldata=list(calldata), sender_address=account)


def tx_hash(account: int, nonce: int, calldata: list[int], bounds: Bounds, chain_id: int, tip: int = TIP,
            query: bool = False) -> int:
    return _invoke(account, nonce, calldata, bounds, tip, [], query).calculate_hash(chain_id)


def broadcast_json(account: int, nonce: int, calldata: list[int], bounds: Bounds, signature: list[int],
                   tip: int = TIP, query: bool = False) -> dict:
    return BroadcastedTransactionSchema().dump(obj=_invoke(account, nonce, calldata, bounds, tip, signature, query))


def sign(tx_hash_value: int, private_key: int, public_key: int) -> list[int]:
    """IcebergAccount's session signature [public_key, r, s], checked against the public key before it is used."""
    r, s = message_signature(tx_hash_value, private_key)
    if not verify_message_signature(tx_hash_value, [r, s], public_key):
        raise TxError("the session key does not match its public key")
    return [public_key, r, s]
