"""Tokens the Starknet wallet path knows, per network. Pinned here: nothing comes from a model, a user or a document.

STRK is the fee token and the asset a plain "send 5 STRK" pays in (the chain's native asset in core.chain). On
Starknet it is an ERC-20 like any other, so a session key moves it with `transfer`, under the per-token limits the
owner set on the account. ETH and STRK have the same addresses on Starknet mainnet, Sepolia and starknet-devnet.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Token:
    symbol: str
    address: int
    decimals: int


STRK = Token("STRK", 0x04718F5A0FC34CC1AF16A1CDEE98FFB20C31F5CD61D6AB07201858F4287C938D, 18)
ETH = Token("ETH", 0x049D36570D4E46F48E99674BD3FCC84644DDD6B96F7C741B1562B82F9E004DC7, 18)

NATIVE = {"starknet-sepolia": STRK}                       # what core.chain calls the native asset
TOKENS = {"starknet-sepolia": {"STRK": STRK, "ETH": ETH}}


def native(chain_key: str) -> Token:
    try:
        return NATIVE[chain_key]
    except KeyError:
        raise ValueError(f"no native token for {chain_key}") from None


def token(chain_key: str, symbol: str) -> Token:
    """The token named `symbol` (case-insensitive) on this network, or ValueError."""
    known = TOKENS.get(chain_key, {})
    found = known.get(str(symbol).strip().upper())
    if found is None:
        raise ValueError(f"{symbol} is not a token this wallet knows on this network "
                         f"(known: {', '.join(known) or 'none'})")
    return found


def by_address(chain_key: str, address: int) -> Token | None:
    return next((t for t in TOKENS.get(chain_key, {}).values() if t.address == address), None)
