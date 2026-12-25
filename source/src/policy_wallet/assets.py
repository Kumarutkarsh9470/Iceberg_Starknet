"""Token amounts as the owner types them and as the chain counts them (base units).

Which tokens a wallet may send, with their addresses and decimals, is starknet_wallet.tokens (pinned per network).
"""


def to_units(text: str, decimals: int) -> int:
    """'1.5' -> 1500000 for 6 decimals. Plain decimals only; more fraction digits than the token has is refused."""
    s = str(text).strip()
    whole, _, frac = s.partition(".")
    if not whole.isdigit() or (frac and not frac.isdigit()) or len(whole) > 30:
        raise ValueError("enter the amount as a plain decimal number, e.g. 1.5")
    frac = frac.rstrip("0")
    if len(frac) > decimals:
        raise ValueError(f"at most {decimals} decimal places for this token")
    value = int(whole) * 10 ** decimals + int(frac.ljust(decimals, "0") or "0")
    if value <= 0:
        raise ValueError("the amount must be greater than zero")
    return value


def show(units: int, decimals: int) -> str:
    whole, frac = divmod(int(units), 10 ** decimals)
    f = str(frac).zfill(decimals).rstrip("0") if decimals else ""
    return f"{whole}.{f}" if f else str(whole)
