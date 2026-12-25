"""The Starknet signer's OWN limits, in front of the IcebergAccount's on-chain ones (keep them equal or stricter).

signer_policy.json of a Starknet wallet:
    {"chain": "starknet-sepolia", "chainId": "SN_SEPOLIA", "maxPerTx": "5", "dailyLimit": "10",
     "sessionExpiresAt": 1798761600}

Amounts are decimal STRK (the chain's native asset, core.chain). They limit plain sends of the native asset, as the
Ethereum signer's maxEthPerTx / dailyLimitEth limit ETH; other tokens are limited by the account's per-token limits
and the owner's Cedar rules. Who may be paid is the account's on-chain allowlist, never this file.
"""
from __future__ import annotations

# TUNABLE PARAMETERS
KNOWN_CHAINS = {"starknet-sepolia": "SN_SEPOLIA"}     # chain key -> Starknet chain id (short string)
REQUIRED_KEYS = frozenset({"chain", "chainId", "maxPerTx", "dailyLimit"})
OPTIONAL_KEYS = frozenset({"sessionExpiresAt"})

import json
import re
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path

import at_rest

from policy_wallet.signer_policy import PolicyFileError

DECIMALS = 18


def chain_id_int(short: str) -> int:
    """A Starknet chain id short string ("SN_SEPOLIA") as the integer the node reports and transaction hashes use."""
    return int.from_bytes(short.encode("ascii"), "big")


def to_base(text: str) -> int:
    """'1.5' -> 1.5 * 10**18 base units (fri). Plain decimals only."""
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]+(\.[0-9]{1,18})?", text):
        raise PolicyFileError(f"{text!r} is not a plain decimal amount")
    try:
        return int(Decimal(text) * 10 ** DECIMALS)
    except InvalidOperation:
        raise PolicyFileError(f"{text!r} is not a number") from None


def from_base(units: int, decimals: int = DECIMALS) -> str:
    s = format(Decimal(units) / Decimal(10 ** decimals), "f")
    return s.rstrip("0").rstrip(".") if "." in s else s


@dataclass(frozen=True)
class StarknetSignerPolicy:
    chain: str                     # core.chain key
    chain_id: int                  # Starknet chain id as an integer
    max_per_tx: int                # base units of the native asset
    daily_limit: int
    session_expires_at: int | None = None
    symbol: str = "STRK"

    @classmethod
    def load(cls, path: Path) -> "StarknetSignerPolicy":
        try:
            raw = json.loads(at_rest.read_text(path))
        except (OSError, ValueError) as e:
            raise PolicyFileError(f"cannot read {path}: {type(e).__name__}") from None
        return cls.from_json(raw)

    @classmethod
    def from_json(cls, raw) -> "StarknetSignerPolicy":
        if not isinstance(raw, dict) or not REQUIRED_KEYS <= set(raw) or set(raw) - REQUIRED_KEYS - OPTIONAL_KEYS:
            raise PolicyFileError("signer policy has missing or unknown fields")
        chain, short = raw["chain"], raw["chainId"]
        if KNOWN_CHAINS.get(chain) != short:
            raise PolicyFileError(f"chain must be one of {sorted(KNOWN_CHAINS)} with its chain id")
        expires_at = raw.get("sessionExpiresAt")
        if expires_at is not None and (type(expires_at) is not int or expires_at < 0):
            raise PolicyFileError("sessionExpiresAt must be a non-negative integer")
        return cls(chain, chain_id_int(short), to_base(raw["maxPerTx"]), to_base(raw["dailyLimit"]), expires_at)

    def to_json(self) -> dict:
        out = {"chain": self.chain, "chainId": KNOWN_CHAINS[self.chain], "maxPerTx": from_base(self.max_per_tx),
               "dailyLimit": from_base(self.daily_limit)}
        if self.session_expires_at is not None:
            out["sessionExpiresAt"] = self.session_expires_at
        return out

    def check_expiry(self, now: int | None = None) -> tuple[bool, str]:
        t = int(time.time()) if now is None else now
        if self.session_expires_at is not None and t >= self.session_expires_at:
            return False, "Nothing was sent: this wallet's session key has expired. Renew it in Admin."
        return True, ""

    def check_send(self, amount: int, chain_id: int, spent_today: int, now: int | None = None) -> tuple[bool, str]:
        ok, why = self.check_expiry(now)
        if not ok:
            return False, why
        if chain_id != self.chain_id:
            return False, "Nothing was sent: this wallet signs only on its own network."
        if amount <= 0:
            return False, "Nothing was sent: the amount must be more than zero."
        if amount > self.max_per_tx:
            return False, f"Nothing was sent: this is over your per-payment limit of {from_base(self.max_per_tx)} {self.symbol}."
        if spent_today + amount > self.daily_limit:
            return False, (f"Nothing was sent: this is over your daily limit of {from_base(self.daily_limit)} {self.symbol} "
                           f"({from_base(max(0, self.daily_limit - spent_today))} {self.symbol} left today).")
        return True, ""
