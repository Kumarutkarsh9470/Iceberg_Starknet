"""What the OWNER of an IcebergAccount signs, built and checked here: the deployment through the Universal Deployer
and the owner's calls on the account (source/contracts-starknet/README.md). The owner signs them in their own
Starknet wallet (Argent X, Braavos) on the owner page (iceberg_engine/owner_bridge.py); nothing here holds or sees
an owner key, and nothing here comes from a model.

    account_class()                      class hash and ABI of the shipped build (contracts-starknet/artifacts)
    Setup / deployment(owner, setup)     the Universal Deployer call and the address it deploys to
    owner_call(account, name, *args)     one owner call on the account
    queue / execute_queued / cancel_queued   the timelock around a power-adding call once the account has a delay
    call_hash / read_queued              a queued call as the account records it
    read_state(rpc, account, tokens)     the account's settings, read in one request
    check_deployment(rpc, address, owner, setup)   what differs between the deployed account and its setup

The account's own rules decide; the checks here only turn an obviously refused call into a clear message first.
"""
from __future__ import annotations

# TUNABLE PARAMETERS
MAX_SETUP_RECIPIENTS = 32          # recipients set by the deployment itself; more are added afterwards, one call each
ARTIFACT_SUBDIR = ("contracts-starknet", "artifacts")   # under the app root (app_paths.app_root())
SIERRA_FILE = "IcebergAccount.contract_class.json"      # written by contracts-starknet/build_artifact.py

import json
from dataclasses import dataclass
from functools import lru_cache

from poseidon_py.poseidon_hash import poseidon_hash_many
from starknet_py.common import create_sierra_compiled_contract
from starknet_py.hash.selector import get_selector_from_name
from starknet_py.hash.sierra_class_hash import compute_sierra_class_hash
from starknet_py.net.udc_deployer.deployer import Deployer

import app_paths

from .calls import FELT_BOUND, U128, split_u256

U64 = 2 ** 64
U256 = 2 ** 256
ADDRESS_BOUND = 2 ** 251 - 256     # Starknet's address domain (core.chain.STARKNET_ADDRESS_BOUND)

# Calls that only take power away: immediate even with a delay. Every other owner call adds power and must be queued
# once the account has a delay (queue_call, then execute_queued when due); set_delay adds power only when it shortens
# the delay (power_adding() decides).
POWER_REMOVING = frozenset({"pause", "revoke_session", "remove_recipient", "lower_token_limits", "lower_fee_limits"})
POWER_ADDING = frozenset({"set_session", "add_recipient", "set_token_limits", "set_fee_limits", "unpause",
                          "set_guardian", "owner_call"})


class OwnerCallError(ValueError):
    """A setup or owner call that cannot be built as asked: shown to the admin as is."""


@dataclass(frozen=True)
class OwnerCall:
    to: int
    entrypoint: str
    calldata: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        for v in (self.to, *self.calldata):
            if type(v) is not int or not 0 <= v < FELT_BOUND:
                raise OwnerCallError("An owner call holds field elements only.")

    def wallet_form(self) -> dict:
        """The call as the Starknet wallet API takes it (wallet_addInvokeTransaction)."""
        return {"contract_address": f"0x{self.to:064x}", "entry_point": self.entrypoint,
                "calldata": [hex(v) for v in self.calldata]}


def _address(v: int, what: str, allow_zero: bool = False) -> int:
    if type(v) is not int or not (0 <= v < ADDRESS_BOUND) or (v == 0 and not allow_zero):
        raise OwnerCallError(f"{what} is not a Starknet address.")
    return v


def _limits(per_tx: int, daily: int, bound: int, what: str) -> None:
    """The account's rule for a limit pair: (0, 0) turns it off, otherwise both above 0 and per_tx <= daily."""
    if not all(type(v) is int and 0 <= v < bound for v in (per_tx, daily)):
        raise OwnerCallError(f"The {what} limits are out of range.")
    if (per_tx == 0) != (daily == 0) or per_tx > daily:
        raise OwnerCallError(f"The {what} limit per payment must be above 0 and not above the daily limit "
                             "(both 0 turns it off).")


@dataclass(frozen=True)
class TokenSetup:
    token: int
    per_tx: int            # the token's base units
    daily: int


@dataclass(frozen=True)
class Setup:
    """Everything the deployment sets besides the owner (the constructor's other arguments)."""
    session_key: int
    session_expiry: int
    recipients: tuple[int, ...] = ()
    tokens: tuple[TokenSetup, ...] = ()
    fee_per_tx: int = 0
    fee_daily: int = 0
    guardian: int = 0

    def __post_init__(self) -> None:
        if type(self.session_key) is not int or not 0 < self.session_key < FELT_BOUND:
            raise OwnerCallError("The session key is missing.")
        if type(self.session_expiry) is not int or not 0 < self.session_expiry < U64:
            raise OwnerCallError("The session needs an expiry time.")
        if len(self.recipients) > MAX_SETUP_RECIPIENTS:
            raise OwnerCallError(f"At most {MAX_SETUP_RECIPIENTS} recipients in the setup; add the rest afterwards.")
        for r in self.recipients:
            _address(r, "A recipient")
        if len(set(self.recipients)) != len(self.recipients):
            raise OwnerCallError("Each recipient once.")
        for t in self.tokens:
            _address(t.token, "A token")
            if t.per_tx == 0:
                raise OwnerCallError("A token in the setup needs limits above 0.")
            _limits(t.per_tx, t.daily, U256, "token")
        if len({t.token for t in self.tokens}) != len(self.tokens):
            raise OwnerCallError("Each token once.")
        _limits(self.fee_per_tx, self.fee_daily, U128, "fee")
        if self.fee_per_tx == 0:
            raise OwnerCallError("A session needs fee caps above 0: without them it could not pay any fee.")
        _address(self.guardian, "The guardian", allow_zero=True)


@lru_cache(maxsize=1)
def account_class() -> tuple[int, list]:
    """(class hash, ABI) of the shipped build. The hash is computed from the file, never typed in: a changed build is
    a different class, which the network must have declared before it can be deployed."""
    path = app_paths.app(*ARTIFACT_SUBDIR, SIERRA_FILE)
    try:
        sierra = path.read_text(encoding="utf-8")
    except OSError:
        raise OwnerCallError(f"The IcebergAccount build is missing ({'/'.join(ARTIFACT_SUBDIR)}/{SIERRA_FILE}). "
                             "Restore it from git.") from None
    compiled = create_sierra_compiled_contract(sierra)
    abi = json.loads(compiled.abi) if isinstance(compiled.abi, str) else compiled.abi
    return compute_sierra_class_hash(compiled), abi


def deployment(owner: int, setup: Setup, salt: int | None = None) -> tuple[OwnerCall, int]:
    """(the Universal Deployer call, the address it deploys to). The deployment is bound to `owner`'s account (the
    UDC's unique mode mixes the sender into the salt): the same call sent from any other account deploys somewhere
    else, which the engine notices because it checks the account at this address afterwards."""
    _address(owner, "The owner")
    class_hash, abi = account_class()
    ctor = {"owner": owner, "guardian": setup.guardian, "session_key": setup.session_key,
            "session_expiry": setup.session_expiry, "recipients": list(setup.recipients),
            "tokens": [{"token": t.token, "per_tx": t.per_tx, "daily": t.daily} for t in setup.tokens],
            "fee_per_tx": setup.fee_per_tx, "fee_daily": setup.fee_daily}
    call, address = Deployer(account_address=owner).create_contract_deployment(
        class_hash=class_hash, abi=abi, calldata=ctor, **({} if salt is None else {"salt": salt}))
    return OwnerCall(call.to_addr, "deployContract", tuple(call.calldata)), address


def _args(name: str, args: tuple) -> tuple[int, ...]:
    if name in ("pause", "revoke_session", "unpause"):
        if args:
            raise OwnerCallError(f"{name} takes no arguments.")
        return ()
    if name in ("add_recipient", "remove_recipient"):
        (recipient,) = args
        return (_address(recipient, "The recipient"),)
    if name == "set_guardian":
        (guardian,) = args
        return (_address(guardian, "The guardian", allow_zero=True),)
    if name in ("set_token_limits", "lower_token_limits"):
        token, per_tx, daily = args
        _address(token, "The token")
        _limits(per_tx, daily, U256, "token")
        return (token, *split_u256(per_tx), *split_u256(daily))
    if name in ("set_fee_limits", "lower_fee_limits"):
        per_tx, daily = args
        _limits(per_tx, daily, U128, "fee")
        return (per_tx, daily)
    if name == "set_session":
        key, expiry = args
        if not (type(key) is int and 0 < key < FELT_BOUND and type(expiry) is int and 0 < expiry < U64):
            raise OwnerCallError("The session key and its expiry are needed.")
        return (key, expiry)
    if name == "set_delay":
        (delay,) = args
        if type(delay) is not int or not 0 <= delay < U64:
            raise OwnerCallError("The delay is out of range.")
        return (delay,)
    raise OwnerCallError(f"Unknown owner call {name!r}.")


def owner_call(account: int, name: str, *args: int) -> OwnerCall:
    try:
        return OwnerCall(_address(account, "The account"), name, _args(name, args))
    except (TypeError, ValueError) as e:      # a wrong number of arguments
        if isinstance(e, OwnerCallError):
            raise
        raise OwnerCallError(f"Wrong arguments for {name}.") from None


def owner_transfer(account: int, token: int, to: int, amount: int) -> OwnerCall:
    """owner_call(token, transfer, [to, amount]) on the account: the owner moves `amount` of `token` out of the
    account, outside the session's limits and allowlist. It adds power: queued while the account has a delay."""
    if type(amount) is not int or not 0 < amount < U256:
        raise OwnerCallError("The amount is out of range.")
    inner = (_address(to, "The recipient"), *split_u256(amount))
    return OwnerCall(_address(account, "The account"), "owner_call",
                     (_address(token, "The token"), get_selector_from_name("transfer"), len(inner), *inner))


def power_adding(call: OwnerCall, current_delay: int) -> bool:
    """Whether the account makes the owner queue this call while it has a delay (the contract's own rule)."""
    if call.entrypoint == "set_delay":
        return call.calldata[0] < current_delay
    return call.entrypoint not in POWER_REMOVING


def queue(call: OwnerCall, slow: bool = False) -> OwnerCall:
    """queue_call(selector, calldata, slow) on the same account. Returns the queued call's id when mined."""
    return OwnerCall(call.to, "queue_call",
                     (get_selector_from_name(call.entrypoint), len(call.calldata), *call.calldata, int(slow)))


def execute_queued(queued_id: int, call: OwnerCall) -> OwnerCall:
    return OwnerCall(call.to, "execute_queued",
                     (queued_id, get_selector_from_name(call.entrypoint), len(call.calldata), *call.calldata))


def cancel_queued(account: int, queued_id: int) -> OwnerCall:
    return OwnerCall(account, "cancel_queued", (queued_id,))


def call_hash(call: OwnerCall) -> int:
    """The account's record of a queued call: poseidon(selector, calldata length, *calldata) (account.cairo call_hash)."""
    return poseidon_hash_many([get_selector_from_name(call.entrypoint), len(call.calldata), *call.calldata])


def read_queued(rpc, account: int, queued_id: int, block="latest") -> dict:
    """The account's QueuedCall `queued_id`: {hash, eta, queued_at, slow, executed, cancelled}."""
    h, eta, queued_at, slow, executed, cancelled = rpc.view(account, "get_queued", queued_id, block=block)[:6]
    return {"hash": h, "eta": eta, "queued_at": queued_at, "slow": bool(slow), "executed": bool(executed),
            "cancelled": bool(cancelled)}


def _u256(lo: int, hi: int) -> int:
    return lo + (hi << 128)


def read_state(rpc, account: int, tokens: dict[str, int], recipients: tuple[int, ...] = (), block="latest") -> dict:
    """The account's settings in ONE request (starknet_wallet.rpc.StarknetRpc.views), all at `block`: owner, guardian,
    session, paused, fee caps and today's fees, delay, queued calls, each token's limits and today's spend, and
    whether each of `recipients` is allowed. `tokens` maps a label to the token's address."""
    labels = list(tokens)
    reads = [(account, "get_owner"), (account, "get_guardian"), (account, "get_session"), (account, "is_paused"),
             (account, "get_fee_limits"), (account, "get_fee_spent_today"), (account, "get_delay"),
             (account, "queued_count")]
    reads += [(account, "get_token_limits", tokens[s]) for s in labels]
    reads += [(account, "get_token_spent_today", tokens[s]) for s in labels]
    reads += [(account, "is_allowed_recipient", r) for r in recipients]
    out = rpc.views(*reads, block=block)
    owner, guardian, session, paused, fees, fee_spent, delay, queued = out[:8]
    n = len(labels)
    limits, spent, allowed = out[8:8 + n], out[8 + n:8 + 2 * n], out[8 + 2 * n:]
    return {
        "owner": owner[0], "guardian": guardian[0], "session_key": session[0], "session_expiry": session[1],
        "paused": bool(paused[0]), "fee_per_tx": fees[0], "fee_daily": fees[1], "fee_spent_today": fee_spent[0],
        "delay": delay[0], "queued_count": queued[0],
        "tokens": {s: {"per_tx": _u256(*limits[i][:2]), "daily": _u256(*limits[i][2:4]),
                       "spent_today": _u256(*spent[i][:2])} for i, s in enumerate(labels)},
        "recipients": {r: bool(a[0]) for r, a in zip(recipients, allowed)},
    }


def class_hash_at(rpc, address: int, block="latest") -> int | None:
    """The class of the contract at `address` at `block`, or None when there is none (the node's CONTRACT_NOT_FOUND)."""
    from .rpc import StarknetRpcError
    try:
        return int(rpc.call("starknet_getClassHashAt", [block, f"0x{address:064x}"]), 16)
    except StarknetRpcError as e:
        if e.transport or e.unreached:
            raise
        return None
    except (TypeError, ValueError):
        raise StarknetRpcError("RPC sent a malformed class hash", transport=True) from None


def check_deployment(rpc, address: int, owner: int, setup: Setup) -> list[str]:
    """What is not as built at `address`: empty when the deployed account is exactly `owner` + `setup`. Read through
    the engine's own RPC, never taken from the owner page's report."""
    deployed = class_hash_at(rpc, address)
    if deployed is None:
        return [f"There is no contract at 0x{address:064x}."]
    if deployed != account_class()[0]:
        return [f"The contract at 0x{address:064x} is class 0x{deployed:064x}, not this IcebergAccount build."]
    tokens = {f"0x{t.token:064x}": t.token for t in setup.tokens}
    state = read_state(rpc, address, tokens, setup.recipients)
    expect = {"owner": owner, "guardian": setup.guardian, "session_key": setup.session_key,
              "session_expiry": setup.session_expiry, "fee_per_tx": setup.fee_per_tx, "fee_daily": setup.fee_daily}
    problems = [f"Its {k.replace('_', ' ')} is {state[k]:#x}, not {v:#x}." for k, v in expect.items() if state[k] != v]
    for t in setup.tokens:
        got = state["tokens"][f"0x{t.token:064x}"]
        if (got["per_tx"], got["daily"]) != (t.per_tx, t.daily):
            problems.append(f"Its limits for token 0x{t.token:064x} differ from the setup.")
    problems += [f"Recipient 0x{r:064x} is not allowed." for r, ok in state["recipients"].items() if not ok]
    if state["paused"]:
        problems.append("It is paused.")
    if state["delay"]:
        problems.append("It has a delay the setup did not set.")
    return problems
