"""Stage 6 transaction build and independent calldata decode (B1-B3)."""
from access_layer.stage6_validation.checks.B._shared import build as build_native_tx, decode_starknet_transfer, transfer_calldata

__all__ = [
    "build_and_verify_tx",
    "build_native_tx",
    "decode_starknet_transfer",
    "transfer_calldata",
]


def build_and_verify_tx(ctx, flag_codes, request_id):
    """Build deterministic transactions and verify decoded bytes match intent."""
    return build_native_tx(ctx, flag_codes, request_id)
