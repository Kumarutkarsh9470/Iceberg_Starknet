"""Value types the interpreter works with: Address and Wei (integer base units).

Address is a format check only, in the active chain's form (core.chain: Ethereum 0x + 40 hex; Starknet a field
element, stored as 0x + 64 hex). Amounts never pass through float: text is parsed with a regex into integer base
units of the chain's native asset (wei on Ethereum, fri on Starknet; the type keeps the name Wei).
"""

# TUNABLE PARAMETERS
# UNIT_DECIMALS: the active chain's units (core.chain); Ethereum {"ETH": 18, "gwei": 9, "wei": 0}
MAX_WHOLE_DIGITS = 30            # rejects absurd amounts before they reach policy
MAX_WEI = 10 ** (MAX_WHOLE_DIGITS + 18) - 1  # representation bound, not a spending authorization
ALLOWED_PADDING = " \t\r\n"

import re
from dataclasses import dataclass

from . import chain
from .chain import UNIT_DECIMALS

_AMOUNT = re.compile(r"(?:([0-9]+)(?:\.([0-9]+))?|\.([0-9]+))")

_SOURCE_AMOUNT = chain.spec_pattern(
    lambda s: rf"(?<![\w.,+\-])([0-9]+(?:\.[0-9]+)?|\.[0-9]+)[ \t]*({s.source_unit_alternation()})\b",
    re.IGNORECASE | re.ASCII,
)
_SOURCE_UNIT_AMOUNT = chain.spec_pattern(
    lambda s: rf"\b({s.source_unit_alternation()})[ \t]+([0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?![\w.,])",
    re.IGNORECASE | re.ASCII,
)


def source_amounts(text: str):
    """Yield explicitly denominated decimal amounts and their numeric spans."""
    found = []
    words = chain.active().unit_words
    for match in _SOURCE_AMOUNT.finditer(text):
        found.append((match.span(1), match[1], words[match[2].lower()]))
    for match in _SOURCE_UNIT_AMOUNT.finditer(text):
        found.append((match.span(2), match[2], words[match[1].lower()]))
    yield from sorted(found, key=lambda item: item[0][0])


class TypeErrorInPlan(ValueError):
    """Raised when text cannot be read as the requested type. The executor turns it into a PlanError."""


@dataclass(frozen=True)
class Address:
    hex: str  # stored lowercase so the same address always compares equal

    def __post_init__(self) -> None:
        spec = chain.active()
        try:
            canonical = spec.canonical(self.hex)
        except chain.ChainError:
            raise TypeErrorInPlan(f"address must be exactly {spec.address_form}") from None
        object.__setattr__(self, "hex", canonical)

    def __str__(self) -> str:
        return self.hex


def parse_address(text: str) -> Address:
    if not isinstance(text, str):
        raise TypeErrorInPlan("address must be a string")
    text = text.strip(ALLOWED_PADDING)
    spec = chain.active()
    try:
        canonical = spec.canonical(text)
    except chain.ChainError:
        raise TypeErrorInPlan(f"not a {spec.address_name}: {text!r}") from None
    return Address(canonical)


@dataclass(frozen=True, order=True)
class Wei:
    value: int

    def __post_init__(self) -> None:
        if type(self.value) is not int or not 0 <= self.value <= MAX_WEI:
            raise TypeErrorInPlan(f"wei must be a non-negative int, got {self.value!r}")

    def __str__(self) -> str:
        return format_wei(self)


def parse_amount(text: str, unit: str) -> Wei:
    """'0.5', 'ETH' -> Wei(5 * 10**17). Rejects signs, commas, exponents and sub-wei fractions."""
    if not isinstance(unit, str) or unit not in UNIT_DECIMALS:
        raise TypeErrorInPlan(f"unknown unit {unit!r}")
    if not isinstance(text, str):
        raise TypeErrorInPlan("amount must be a string")
    m = _AMOUNT.fullmatch(text.strip(ALLOWED_PADDING))
    if not m:
        raise TypeErrorInPlan(f"not a plain decimal amount: {text!r}")
    whole, frac = m.group(1) or "0", (m.group(2) or m.group(3) or "").rstrip("0")
    if len(whole) > MAX_WHOLE_DIGITS:
        raise TypeErrorInPlan(f"amount too large: {text!r}")
    decimals = UNIT_DECIMALS[unit]
    if len(frac) > decimals:
        raise TypeErrorInPlan(f"{text} {unit} is finer than 1 {chain.active().base_unit}")
    return Wei(int(whole) * 10 ** decimals + (int(frac.ljust(decimals, "0")) if frac else 0))


def format_wei(w: Wei) -> str:
    """Exact string in the native asset, no rounding: Wei(5*10**17) -> '0.5 ETH' (Starknet: '0.5 STRK')."""
    spec = chain.active()
    decimals = spec.units[spec.native_symbol]
    whole, frac = divmod(w.value, 10 ** decimals)
    frac_s = str(frac).zfill(decimals).rstrip("0")
    return f"{whole}.{frac_s} {spec.native_symbol}" if frac_s else f"{whole} {spec.native_symbol}"