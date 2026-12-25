"""Calls an IcebergAccount session key may sign, and the account's __execute__ calldata.

A session key may only (source/contracts-starknet/src/account.cairo, _check_session_tx):
  - call `transfer(recipient, amount: u256)` on a token the owner enabled, to an allowlisted recipient;
  - call the account itself for pause / revoke_session / lower_token_limits / lower_fee_limits.
The engine builds only `transfer` and `pause`. Everything here is plain integers (felts); nothing comes from a model.

__execute__ calldata of a Cairo 1 account (Array<Call>, Serde):
    [n_calls, to_1, selector_1, len_1, *calldata_1, to_2, ...]
"""
from __future__ import annotations

from dataclasses import dataclass

from starknet_py.hash.selector import get_selector_from_name

FELT_BOUND = 2 ** 251 + 17 * 2 ** 192 + 1          # the Stark field prime: every felt is below it
U128 = 2 ** 128

TRANSFER = get_selector_from_name("transfer")
PAUSE = get_selector_from_name("pause")


class CallError(ValueError):
    """Calldata that is not one of the calls this engine signs."""


@dataclass(frozen=True)
class Call:
    to: int
    selector: int
    calldata: tuple[int, ...]

    def __post_init__(self) -> None:
        for v in (self.to, self.selector, *self.calldata):
            if type(v) is not int or not 0 <= v < FELT_BOUND:
                raise CallError("a call holds felts only")


def split_u256(amount: int) -> tuple[int, int]:
    if type(amount) is not int or not 0 <= amount < 2 ** 256:
        raise CallError("an amount is a u256")
    return amount % U128, amount // U128


def transfer(token: int, recipient: int, amount: int) -> Call:
    low, high = split_u256(amount)
    return Call(token, TRANSFER, (recipient, low, high))


def pause(account: int) -> Call:
    return Call(account, PAUSE, ())


def execute_calldata(calls: list[Call] | tuple[Call, ...]) -> list[int]:
    out = [len(calls)]
    for c in calls:
        out += [c.to, c.selector, len(c.calldata), *c.calldata]
    return out


def decode_execute(calldata: list[int]) -> list[Call]:
    """The calls in __execute__ calldata; CallError if it is malformed or has anything left over."""
    try:
        n, i, calls = calldata[0], 1, []
        for _ in range(n):
            to, selector, length = calldata[i], calldata[i + 1], calldata[i + 2]
            body = calldata[i + 3:i + 3 + length]
            if len(body) != length:
                raise CallError("calldata ends inside a call")
            calls.append(Call(to, selector, tuple(body)))
            i += 3 + length
    except (IndexError, TypeError):
        raise CallError("calldata is not an array of calls") from None
    if i != len(calldata):
        raise CallError("calldata has data after its calls")
    return calls


def transfer_args(call: Call) -> tuple[int, int, int]:
    """(token, recipient, amount) of a transfer call; CallError for anything else."""
    if call.selector != TRANSFER or len(call.calldata) != 3:
        raise CallError("not a transfer call")
    recipient, low, high = call.calldata
    if low >= U128 or high >= U128:
        raise CallError("not a u256 amount")
    return call.to, recipient, low + high * U128
