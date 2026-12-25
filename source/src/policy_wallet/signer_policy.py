"""Shared pieces of the signer's own policy file: the error it raises and the amount text it shows.

The policy itself (signer_policy.json: chain, limits, session expiry) is starknet_wallet.policy.StarknetSignerPolicy.
It sits IN FRONT of the account's on-chain limits; keep it equal or stricter.
"""
from decimal import Decimal


class PolicyFileError(Exception):
    pass


def base_to_text(units: int, decimals: int = 18) -> str:
    """An amount in base units as a plain decimal, without trailing zeros ("0.05")."""
    s = format(Decimal(units) / Decimal(10 ** decimals), "f")
    return s.rstrip("0").rstrip(".") if "." in s else s
