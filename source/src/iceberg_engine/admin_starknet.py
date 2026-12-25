# TUNABLE PARAMETERS
MAX_SESSION_DAYS = 365            # longest session the admin panel sets on the account (as on Ethereum)
MAX_FUND_STRK = "500"             # largest STRK top-up the panel builds (guards against a mistyped amount)
DEFAULT_FEE_PER_TX = "1"          # STRK the account may pay in network fees per session transaction. The signer bounds
                                  # a transaction's fee at 1.5x the estimated amounts at 2x the estimated prices
                                  # (starknet_wallet/tx.py); a devnet transfer's bound is far below 0.1 STRK
DEFAULT_FEE_DAILY = "10"          # ... and per UTC day
MAX_QUEUE_SCAN = 16               # after a queue_call is mined, the newest queued ids searched for it
SETTLED = ("ACCEPTED_ON_L2", "ACCEPTED_ON_L1")   # finality at which a receipt's execution status is final
L1_RPC_ENV = "ICEBERG_L1_RPC_URL"  # the Ethereum RPC admin.chain.verify reads the settled Starknet block through;
                                  # unset: policy_wallet.config.DEFAULT_RPC_URL (a public Ethereum Sepolia provider)
STARKNET_RPC_PRESETS = (          # (id, label, url) offered in the panel; any other http(s) URL can be typed. The public
                                  # ones see this computer's IP address and every request; both serve storage proofs
                                  # (checked 2026-12-25), which admin.chain.verify needs
    ("devnet", "Local starknet-devnet (127.0.0.1:5050)", "http://127.0.0.1:5050/rpc"),
    ("publicnode-sepolia", "Public provider: PublicNode", "https://starknet-sepolia-rpc.publicnode.com"),
    ("zan-sepolia", "Public provider: ZAN", "https://api.zan.top/public/starknet-sepolia/rpc/v0_10"),
)

"""Admin ops on Starknet: the IcebergAccount's owner actions, signed in the owner's own Starknet wallet (Argent X,
Braavos) on the owner page (owner_bridge.py), and the Starknet wallet files (starknet_wallet/profiles.py).

admin.py dispatches here when this process runs on Starknet (core.chain); the op names, parameters and replies are
the same as on Ethereum where the two chains share the idea. Ops that do not depend on the chain (activate,
archive, delete, freeze, unfreeze, the session address book, open and cancel an owner action) run admin.py's own
code over this chain's own data folder. Ops for what Starknet does not have here (private payments, the legacy
single-wallet import) are refused with the chain's name.

    admin.rpc.set / reset          a Starknet RPC: it must answer as Starknet Sepolia. Public endpoints are offered
                                   as presets, but none is the default: nobody is sent a request before the admin
                                   chooses one
    admin.list                     wallets, the active one, the RPC, whether the shipped build can be deployed
    admin.create {label, password} a new wallet with its own Stark session key
    admin.status {id}              signer policy from disk and the account's settings through the RPC
    admin.wallet.use {id, address} record an existing IcebergAccount after checking its class and owner on-chain
    admin.chain.begin {id, action, args}
        deploy      {per_tx, daily, duration, unit (or days), recipients, tokens, fee_per_tx, fee_daily, guardian,
                    fund}: one owner transaction deploys the account through the Universal Deployer with the whole
                    setup (and funds it)
        apply       {per_tx, daily, duration, unit, tokens}: the session renewed and every limit that differs from
                    the account's now, in one owner transaction (the panel's session card, as on Ethereum)
        pause, unpause, revoke_session, session {duration, unit (or days)}, add_recipient / remove_recipient
        (allow / disallow) {address}, token_limits {symbol, per_tx, daily}, fee_limits {per_tx, daily}, guardian
        (set_guardian) {address}, delay {seconds}, fund {amount}, withdraw {amount, to}, send_token {symbol,
        amount, to}, run_queued / cancel_queued {queued_id}
    admin.chain.wait {token, seen} the engine settles a sent transaction from its own RPC's receipt, then checks what
                                   it changed: a deployment is recorded only when the account at the computed
                                   address has this build's class, this owner and exactly this setup
    admin.chain.details {id}       the account's settings, balances and allowlist read from the chain (starknet_views)
    admin.chain.verify {id}        the same settings and balances from a storage proof, linked to the Starknet block
                                   settled on Ethereum (starknet_wallet/verified.py), compared with the RPC's plain
                                   answers at that block

The account's rules decide what the owner may do; the engine only builds calls and reads the result. While the
account has a delay, a call that adds power is queued (queue_call) and run from the panel once it is due
(run_queued); one owner transaction may queue several. Only the owner's wallet holds the owner key.
"""

import contextvars
import functools
import re
import time
from decimal import Decimal

from core import chain

from . import EngineError
from .owner_bridge import BRIDGE, FINAL

# What the admin page offers for this chain's wallet (admin.list "features"; admin.py lists Ethereum's): owner
# transfers out of the account, network fee caps and the owner timelock. No session gas (the account pays its own
# fees) and no private payments.
ADMIN_FEATURES = ("withdraw", "send_token", "fee_caps", "timelock", "verified_reads")
UNIT_SECONDS = {"minutes": 60, "hours": 3600, "days": 86400}
ACTION_NAMES = {"allow": "add_recipient", "disallow": "remove_recipient", "set_guardian": "guardian"}  # the page's
MAX_DELAY_S = 30 * 86400          # the account's MAX_DELAY
NO_SIGNER_CHANGE = ("fund", "add_recipient", "remove_recipient", "withdraw", "send_token")   # cannot touch the session


# ---------------------------------------------------------------- shared helpers

def _admin_mod():
    from . import admin
    return admin


def _sn():
    """The Starknet packages (starknet-py & co.). Say so plainly when they are missing."""
    try:
        from policy_wallet import config
        from starknet_wallet import owner, profiles, tokens
        from starknet_wallet.policy import from_base
        from starknet_wallet.rpc import StarknetRpc, StarknetRpcError
    except ModuleNotFoundError as e:
        raise EngineError("missing_packages", f"Starknet support needs `{e.name}`. Install the pinned packages: "
                          "pip install -r requirements.txt") from None
    return config, owner, profiles, tokens, from_base, StarknetRpc, StarknetRpcError


def _call(fn, *args, **kwargs):
    _, owner, profiles, _, _, _, rpc_error = _sn()
    try:
        return fn(*args, **kwargs)
    except (profiles.ProfileError, owner.OwnerCallError) as e:
        raise EngineError("refused", str(e)) from None
    except rpc_error as e:
        raise EngineError("rpc", f"RPC: {e}") from None


def _spec():
    return chain.active()


def _chain_id() -> str:
    from starknet_wallet.policy import KNOWN_CHAINS
    return KNOWN_CHAINS[_spec().key]


def _rpc_url() -> str:
    """The saved choice, else POLICY_WALLET_RPC_URL; never an Ethereum default (payments._rpc_url does the same)."""
    import os
    config = _sn()[0]
    return config.saved_rpc_url() or os.environ.get("POLICY_WALLET_RPC_URL", "")


def _rpc(pid: str | None = None):
    url = _rpc_url()
    if not url:
        raise EngineError("rpc", f"Choose a {_spec().name} RPC first (RPC, in the admin panel).")
    StarknetRpc = _sn()[5]
    try:
        client = StarknetRpc(url, wallet=pid)
    except ValueError as e:
        raise EngineError("rpc", str(e)) from None
    opened = _OPENED.get()
    if opened is not None:
        opened.append(client)
    return client


# the RPC clients opened while one admin op runs (op() closes them when it ends: each keeps a connection alive)
_OPENED: contextvars.ContextVar = contextvars.ContextVar("starknet_admin_rpc_clients", default=None)


def _closing_rpcs(fn):
    """`fn`, with every RPC client it opens through _rpc closed when it returns or raises."""
    @functools.wraps(fn)
    def run(*args, **kwargs):
        opened: list = []
        token = _OPENED.set(opened)
        try:
            return fn(*args, **kwargs)
        finally:
            _OPENED.reset(token)
            for client in opened:
                client.close()
    return run


def _checked_rpc(pid: str | None = None):
    """The RPC, after checking it is on this chain: a call built for one network is never checked on another."""
    from starknet_wallet.policy import chain_id_int
    r = _rpc(pid)
    try:
        got = _call(r.chain_id)
        if got != chain_id_int(_chain_id()):
            raise EngineError("refused", f"The RPC is not on {_spec().name} (it reports chain {got:#x}).")
    except BaseException:
        r.close()
        raise
    return r


def _account(v: object, what: str, allow_zero: bool = False) -> int:
    """A Starknet address typed in a form, as an integer."""
    if isinstance(v, str) and not v.strip() and allow_zero:
        return 0
    try:
        return int(_spec().canonical(v.strip() if isinstance(v, str) else v), 16)
    except (TypeError, ValueError, AttributeError):
        raise EngineError("refused", f"Enter a Starknet address (0x + up to 64 hex) for {what}.") from None


_PLAIN = re.compile(r"([0-9]{1,30})(?:\.([0-9]+))?")   # an amount as the panel takes it: digits, one optional point


def _hex(v: int) -> str:
    return f"0x{v:064x}"


def _amount(v: object, decimals: int, what: str, allow_zero: bool = False) -> int:
    """'1.5' -> base units of a token with `decimals`. Plain decimals only."""
    m = _PLAIN.fullmatch(v.strip()) if isinstance(v, str) else None
    if m is None:
        raise EngineError("refused", f"Enter {what} as a plain amount, e.g. 5.")
    if len(m[2] or "") > decimals:
        raise EngineError("refused", f"Enter {what} with at most {decimals} decimals.")
    units = int(Decimal(v.strip()).scaleb(decimals))
    if units == 0 and not allow_zero:
        raise EngineError("refused", f"{what.capitalize()} must be greater than zero.")
    if units >= 2 ** 128:
        raise EngineError("refused", f"{what.capitalize()} is too large.")
    return units


def _native():
    return _sn()[3].native(_spec().key)


def _strk(v: object, what: str, allow_zero: bool = False) -> int:
    return _amount(v, _native().decimals, what, allow_zero)


def _show(units: int, decimals: int = 18) -> str:
    return _sn()[4](units, decimals)


def _mine(pid: str) -> dict:
    return _admin_mod()._mine(pid)


def _admin() -> str:
    return _admin_mod()._admin()


def _session_seconds(args: dict) -> tuple[int, str]:
    """How long a session lasts: the panel's {duration, unit} (as on Ethereum), or {days}. (seconds, "3 days")."""
    if "duration" in args:
        n, unit = args.get("duration"), args.get("unit", "days")
        if unit not in UNIT_SECONDS:
            raise EngineError("bad_request", "unit must be minutes, hours, or days")
    else:
        n, unit = args.get("days"), "days"
    most = MAX_SESSION_DAYS * 86400 // UNIT_SECONDS[unit]
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= most:
        raise EngineError("refused", f"Session duration must be 1 to {most} whole {unit}.")
    return n * UNIT_SECONDS[unit], f"{n} {unit[:-1] if n == 1 else unit}"


def _block_time(r) -> int:
    block = _call(r.latest_block)
    t = block.get("timestamp")
    if type(t) is not int or t <= 0:
        raise EngineError("rpc", "RPC sent a block without a time.")
    return t


def unavailable(subject: str):
    """An op for what this chain does not have here. `subject` carries its verb ("Private payments are")."""
    def op(params: dict, event) -> dict:
        raise EngineError("refused", f"{subject} not available on {_spec().name} in this version.")
    return op


# ---------------------------------------------------------------- RPC choice

def _rpc_view() -> dict:
    from urllib.parse import urlsplit
    config = _sn()[0]
    from policy_wallet import rpc
    import os
    url = _rpc_url()
    env_url = os.environ.get("POLICY_WALLET_RPC_URL") or ""
    host = (urlsplit(url).hostname or "?") if url else None
    origin = config.rpc_origin()
    return {"host": host or "none", "source": config.rpc_source() if url else "none",
            "external": bool(url) and not rpc.is_loopback(urlsplit(url).hostname),
            "origin": origin if url else "none",
            "reset_to": "none" if config.rpc_origin_after_reset() == "default" else config.rpc_origin_after_reset(),
            "env_host": (urlsplit(env_url).hostname or "?") if env_url else None,
            "preset": next((pid for pid, _, u in STARKNET_RPC_PRESETS if u == url), None),
            "presets": [{"id": pid, "label": label} for pid, label, _ in STARKNET_RPC_PRESETS]}


def op_rpc_set(params: dict, event) -> dict:
    """Use another RPC from now on: a preset id or a typed URL. It must answer as this Starknet network first.
    https is required except for this computer (an API key in a plain-http URL would travel in clear)."""
    from urllib.parse import urlsplit
    from starknet_wallet.policy import chain_id_int
    config, _, _, _, _, StarknetRpc, rpc_error = _sn()
    adm = _admin_mod()
    preset = params.get("preset")
    if preset is not None:
        url = next((u for pid, _, u in STARKNET_RPC_PRESETS if pid == preset), None)
        if url is None:
            raise EngineError("bad_request", "unknown preset")
    else:
        url = adm._str(params, "url", adm.MAX_RPC_URL_CHARS).strip()
    parts = urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme not in ("http", "https") or not parts.hostname or (parts.scheme == "http" and not local):
        raise EngineError("refused", "Use an https:// URL (plain http only for 127.0.0.1 / localhost).")
    probe = StarknetRpc(url)
    try:
        got = probe.chain_id()
    except (rpc_error, ValueError, OSError) as e:
        raise EngineError("rpc", f"That RPC did not answer: {e}") from None
    finally:
        probe.close()
    if got != chain_id_int(_chain_id()):
        raise EngineError("refused", f"That RPC is not on {_spec().name} (it reports chain {got:#x}).")
    config.save_rpc_url(url)
    return {"rpc": _rpc_view(), "chain_id": _chain_id()}


def op_rpc_reset(params: dict, event) -> dict:
    config = _sn()[0]
    config.save_rpc_url(None)
    return {"rpc": _rpc_view()}


# ---------------------------------------------------------------- wallets

def _deploy_problem() -> str | None:
    _, owner, _, _, _, _, _ = _sn()
    try:
        owner.account_class()
        return None
    except owner.OwnerCallError as e:
        return str(e)
    except (OSError, ValueError, KeyError) as e:
        return f"The IcebergAccount build cannot be read: {type(e).__name__}: {e}"


def op_list(params: dict, event) -> dict:
    config, _, profiles, _, _, _, _ = _sn()
    me = _admin()
    mine = [w for w in profiles.list_profiles() if profiles.belongs_to(w, me)]
    active = config.active_profile()
    problem = _deploy_problem()
    return {
        "profiles": mine, "active": active if any(w["id"] == active for w in mine) else None, "legacy": None,
        "rpc_host": _rpc_view()["host"], "rpc": _rpc_view(), "can_deploy": problem is None, "deploy_problem": problem,
        "chains": [{"id": _chain_id(), "label": _spec().name}], "chain": _spec().key,
        "features": list(ADMIN_FEATURES), "fee_defaults": {"per_tx": DEFAULT_FEE_PER_TX, "daily": DEFAULT_FEE_DAILY,
                                                            "unit": _native().symbol},
        "min_password": config.MIN_PASSWORD_LEN, "max_session_days": MAX_SESSION_DAYS,
        "actions": [{**a.public(), "id": a.meta.get("id"), "action": a.meta.get("action")} for a in BRIDGE.open_actions()
                    if str(a.meta.get("admin") or "").lower() == me.lower()],
    }


def op_create(params: dict, event) -> dict:
    _, _, profiles, _, _, _, _ = _sn()
    adm = _admin_mod()
    if params.get("chain_id") not in (None, _chain_id()):
        raise EngineError("refused", f"This app runs on {_spec().name}: a new wallet is created for {_chain_id()}.")
    if params.get("phone_token") is not None:
        raise EngineError("refused", f"Phone wallets are not available on {_spec().name} in this version.")
    password = params.get("password")
    if not isinstance(password, str) or len(password) > 1024:
        raise EngineError("bad_request", "password must be a string")
    try:
        return {"profile": _call(profiles.create, adm._str(params, "label", 80), password, _admin())}
    finally:
        password = None   # best effort; Python cannot wipe the string the request JSON was parsed into


def _token_choices() -> list[dict]:
    """The tokens the setup form sets limits for, besides the native asset (its own per_tx / daily boxes)."""
    t = _sn()[3]
    native = _native()
    return [{"symbol": s, "address": _hex(k.address), "decimals": k.decimals}
            for s, k in t.TOKENS[_spec().key].items() if k is not native]


def op_status(params: dict, event) -> dict:
    """Signer policy from disk and the account's settings through the RPC. RPC problems are returned, not raised,
    so the panel still shows the local half."""
    _, owner, profiles, tokens, _, _, rpc_error = _sn()
    adm = _admin_mod()
    pid = adm._id(params)
    info = _mine(pid)
    raw = _call(profiles.policy_raw, pid)
    recipients, book_error = adm._address_book(pid)
    exp = raw.get("sessionExpiresAt")
    out = {
        "profile": info, "rpc_host": _rpc_view()["host"],
        "policy": {"per_tx": raw.get("maxPerTx"), "daily": raw.get("dailyLimit"), "chain_id": raw.get("chainId"),
                   "unit": _native().symbol, "session_expires": exp,
                   "session_expires_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(exp)) if exp else None},
        "recipients": recipients, "address_book_error": book_error, "session_book": adm._session_book(pid),
        "private_contacts": [], "chain": None, "rpc_error": None,
        "setup_tokens": _token_choices(), "setup_pairs": [], "setup_lending": None, "shared_vault": None,
        # the changes this app queued; with the account read, also when each can run (eta, by block time) and its
        # state there: waiting, due, ran, cancelled ("unknown": the account has no such id)
        "queued": [{"id": k, "title": v["title"]} for k, v in sorted(_call(profiles.queued, pid).items())],
    }
    wallet = info.get("wallet")
    if not wallet:
        return out
    try:
        out["chain"] = _chain_state(_rpc(pid), info, wallet, out["queued"])
    except (rpc_error, ValueError, OSError, EngineError) as e:
        out["rpc_error"] = str(e)
        return out
    # Shown this once with its final state; the record cannot be used again. An id the account does not have
    # ("unknown": another network behind the RPC?) stays, so the mismatch keeps showing.
    for q in out["queued"]:
        if q.get("state") in ("ran", "cancelled"):
            _call(profiles.forget_queued, pid, q["id"])
    return out


def _chain_state(r, info: dict, wallet: str, queued: list | None = None) -> dict:
    """admin.status "chain": the account at one block. The keys the two chains share are Ethereum's (admin.py
    _chain_state): the native asset's balance and limits as "*_eth" (named by "unit"), the session as session_key /
    session_is_ours / session_expired, the tokens as {"token_support", "tokens", "swaps"}. Then what only the
    IcebergAccount has: fee caps, delay, queued changes. There is no session gas: the account pays its own fees.
    Each entry of `queued` (admin.status "queued") gets its eta and state at the same block."""
    from starknet_wallet.policy import chain_id_int
    _, owner, _, tokens, _, _, _ = _sn()
    listed = tokens.TOKENS[_spec().key]
    native = _native()
    account = int(wallet, 16)
    on = chain_id_int(_chain_id())
    got = _call(r.chain_id)
    block = _call(r.latest_block)
    at = {"block_number": block["block_number"]} if type(block.get("block_number")) is int else "latest"
    state = _call(owner.read_state, r, account, {s: k.address for s, k in listed.items()}, block=at)
    balances = dict(zip(listed, _call(r.views, *[(k.address, "balance_of", account) for k in listed.values()],
                                      block=at)))
    now = int(block["timestamp"])
    key, expiry = state["session_key"], state["session_expiry"]
    mine = str(info.get("session_address") or "").lower()
    lim = state["tokens"][native.symbol]
    for q in queued or ():
        if not 0 <= q["id"] < state["queued_count"]:
            q.update({"eta": None, "eta_at": None, "state": "unknown"})
            continue
        on_chain = _call(owner.read_queued, r, account, q["id"], block=at)
        eta = on_chain["eta"]
        q.update({"eta": eta, "eta_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(eta)),
                  "state": "ran" if on_chain["executed"] else "cancelled" if on_chain["cancelled"]
                  else "due" if now >= eta else "waiting"})
    amount = lambda units, k: _show(units, k.decimals)   # noqa: E731
    rows = [{"symbol": s, "address": _hex(k.address), "decimals": k.decimals,
             "balance": amount(balances[s][0] + (balances[s][1] << 128), k),
             "per_tx": amount(state["tokens"][s]["per_tx"], k), "daily": amount(state["tokens"][s]["daily"], k),
             "allowed": state["tokens"][s]["per_tx"] > 0}
            for s, k in listed.items() if k is not native]
    return {
        "chain_id": _chain_id(), "chain_mismatch": got != on, "unit": native.symbol,
        "balance_eth": amount(balances[native.symbol][0] + (balances[native.symbol][1] << 128), native),
        "owner": _hex(state["owner"]), "guardian": _hex(state["guardian"]) if state["guardian"] else None,
        "session_key": _hex(key), "session_is_ours": bool(mine) and _hex(key) == mine,
        "session_expires": expiry, "session_expired": expiry <= now,
        "session_expires_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expiry)) if expiry else None,
        "per_tx_eth": amount(lim["per_tx"], native), "daily_eth": amount(lim["daily"], native),
        "remaining_today_eth": amount(max(0, lim["daily"] - lim["spent_today"]), native),
        "paused": state["paused"],
        "tokens": {"token_support": True, "tokens": rows, "swaps": None},
        "fee_per_tx": _show(state["fee_per_tx"]), "fee_daily": _show(state["fee_daily"]),
        "fee_spent_today": _show(state["fee_spent_today"]), "delay": state["delay"],
        "queued_count": state["queued_count"],
    }


def _sync_signer_session(pid: str, r=None) -> dict:
    """Write the account's session (its key's expiry and the STRK limits) into this wallet's signer policy. A session
    that is not this wallet's key, or STRK limits of 0, is recorded as expired: the signer refuses until it is set."""
    _, owner, profiles, _, _, _, _ = _sn()
    info = _mine(pid)
    wallet, mine = info.get("wallet"), str(info.get("session_address") or "").lower()
    if not wallet:
        return {}
    r = r or _rpc(pid)
    native = _native()
    state = _call(owner.read_state, r, int(wallet, 16), {native.symbol: native.address})
    limits = state["tokens"][native.symbol]
    if not mine or _hex(state["session_key"]) != mine or limits["per_tx"] == 0 or limits["daily"] == 0:
        _call(profiles.set_session_expiry, pid, 0)
        return {"session": "inactive"}
    per, day = _show(limits["per_tx"], native.decimals), _show(limits["daily"], native.decimals)
    _call(profiles.set_limits, pid, per, day, expires_at=int(state["session_expiry"]), update_expiry=True)
    return {"session": "active", "per_tx": per, "daily": day, "unit": native.symbol,
            "expires": int(state["session_expiry"])}


def _verify_wallet(pid: str, address: str) -> dict:
    """Check the account at `address` through the engine's RPC before recording it: this build's class, and the
    logged-in admin as its owner (a wallet recorded with another owner would belong to that account)."""
    _, owner, profiles, _, _, _, _ = _sn()
    me = _admin()
    _mine(pid)
    wallet = _account(address, "the account")
    r = _checked_rpc(pid)
    cls = _call(owner.class_hash_at, r, wallet)
    if cls is None:
        raise EngineError("refused", f"There is no contract at {_hex(wallet)} on {_spec().name}.")
    if cls != _call(owner.account_class)[0]:
        raise EngineError("refused", f"The contract at {_hex(wallet)} is not this app's IcebergAccount build "
                                     f"(class {cls:#x}).")
    (got_owner,) = _call(r.view, wallet, "get_owner")[:1]
    if _hex(got_owner) != me.lower():
        raise EngineError("refused", f"That account's owner is {_hex(got_owner)}, not the account you are logged in "
                                     f"with ({me}). Log in with the owner's account to manage it.")
    _call(profiles.record_wallet, pid, _hex(wallet), _hex(got_owner), _chain_id())
    return {"wallet": _hex(wallet), "owner": _hex(got_owner), "chain_id": _chain_id()}


def op_wallet_use(params: dict, event) -> dict:
    adm = _admin_mod()
    pid = adm._id(params)
    done = _verify_wallet(pid, adm._str(params, "address", 80))
    _payments()._invalidate()
    try:
        done["signer"] = _sync_signer_session(pid)
    except EngineError as e:
        done["record_error"] = f"Recorded, but the signer was not updated: {e}"
    return done


def _payments():
    from . import payments
    return payments


# ---------------------------------------------------------------- owner actions

def _setup(pid: str, info: dict, args: dict, r) -> tuple[object, list[str], int]:
    """(owner.Setup, readable lines, STRK to fund the account with) from the deploy form."""
    _, owner, _, tokens, _, _, _ = _sn()
    native = _native()
    session = info.get("session_address")
    if not isinstance(session, str):
        raise EngineError("refused", "This wallet has no session key.")
    seconds, length = _session_seconds(args)
    per, day = _strk(args.get("per_tx"), "the per-payment limit"), _strk(args.get("daily"), "the daily limit")
    if per > day:
        raise EngineError("refused", "The per-payment limit cannot be above the daily limit.")
    token_setups, lines = [owner.TokenSetup(native.address, per, day)], []
    lines.append(f"{native.symbol}: up to {_show(per)} per payment, {_show(day)} per UTC day")
    raw_tokens = args.get("tokens") or []
    if not isinstance(raw_tokens, list):
        raise EngineError("bad_request", "tokens must be a list")
    listed = tokens.TOKENS[_spec().key]
    for t in raw_tokens:
        if not isinstance(t, dict) or t.get("symbol") not in listed or listed[t["symbol"]] is native:
            raise EngineError("refused", f"Token limits are for {', '.join(s for s in listed if listed[s] is not native)}.")
        k = listed[t["symbol"]]
        tp = _amount(t.get("per_tx"), k.decimals, f"the {k.symbol} per-payment limit")
        td = _amount(t.get("daily"), k.decimals, f"the {k.symbol} daily limit")
        if tp > td:
            raise EngineError("refused", f"The {k.symbol} per-payment limit cannot be above its daily limit.")
        token_setups.append(owner.TokenSetup(k.address, tp, td))
        lines.append(f"{k.symbol}: up to {_show(tp, k.decimals)} per payment, {_show(td, k.decimals)} per UTC day")
    fee_tx = _strk(args.get("fee_per_tx") or DEFAULT_FEE_PER_TX, "the fee cap per transaction")
    fee_day = _strk(args.get("fee_daily") or DEFAULT_FEE_DAILY, "the daily fee cap")
    if fee_tx > fee_day:
        raise EngineError("refused", "The fee cap per transaction cannot be above the daily fee cap.")
    lines.append(f"Network fees, paid by the account in {native.symbol}: up to {_show(fee_tx)} per transaction, "
                 f"{_show(fee_day)} per UTC day")
    raw_recipients = args.get("recipients") or []
    if not isinstance(raw_recipients, list) or len(raw_recipients) > owner.MAX_SETUP_RECIPIENTS:
        raise EngineError("refused", f"At most {owner.MAX_SETUP_RECIPIENTS} recipients in the setup.")
    recipients = []
    for v in raw_recipients:
        a = _account(v, "a recipient")
        if a not in recipients:
            recipients.append(a)
    lines.append(f"Recipients the session key may pay: {len(recipients)}" if recipients
                 else "Recipients: none yet (add them later, one owner call each)")
    lines += [f"  {_hex(a)}" for a in recipients]
    guardian = _account(args.get("guardian") or "", "the guardian", allow_zero=True)
    lines.append(f"Guardian (may pause and lower limits): {_hex(guardian)}" if guardian else "Guardian: none")
    expiry = _block_time(r) + seconds
    lines.append(f"Session key {session} (this wallet's own), valid for {length}, until "
                 f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(expiry))}")
    fund = _strk(args.get("fund") or "0", "the top-up", allow_zero=True)
    if fund > _strk(MAX_FUND_STRK, "the top-up"):
        raise EngineError("refused", f"Top up at most {MAX_FUND_STRK} {native.symbol} at once.")
    setup = _call(owner.Setup, session_key=int(session, 16), session_expiry=expiry, recipients=tuple(recipients),
                  tokens=tuple(token_setups), fee_per_tx=fee_tx, fee_daily=fee_day, guardian=guardian)
    return setup, lines, fund


def _declared(r, class_hash: int) -> bool:
    _, _, _, _, _, _, rpc_error = _sn()
    try:
        r.call("starknet_getClass", ["latest", _hex(class_hash)])
        return True
    except rpc_error as e:
        if e.transport or e.unreached:
            raise EngineError("rpc", f"RPC: {e}") from None
        return False


def _build_deploy(pid: str, info: dict, args: dict) -> tuple[str, list[str], dict, dict]:
    _, owner, _, _, _, _, _ = _sn()
    if info.get("wallet"):
        raise EngineError("refused", "This wallet already has its account. Create another wallet to deploy again.")
    problem = _deploy_problem()
    if problem:
        raise EngineError("refused", problem)
    me = int(_admin(), 16)
    r = _checked_rpc(pid)
    class_hash = _call(owner.account_class)[0]
    if not _declared(r, class_hash):
        raise EngineError("refused", f"The IcebergAccount class {_hex(class_hash)} is not declared on {_spec().name} "
                                     "yet. It must be declared once before any account can be deployed "
                                     "(source/contracts-starknet/README.md).")
    setup, lines, fund = _setup(pid, info, args, r)
    call, address = _call(owner.deployment, me, setup)
    calls = [call]
    native = _native()
    if fund:
        calls.append(_call(owner.OwnerCall, native.address, "transfer", (address, *_split(fund))))
        lines.append(f"Then send {_show(fund)} {native.symbol} from your account to the new account (it pays its own fees)")
    else:
        lines.append(f"Send {native.symbol} to the new account afterwards: it pays its own network fees")
    lines = [f"New IcebergAccount at {_hex(address)}, owned by your account {_hex(me)}",
             f"Class {_hex(class_hash)} (the app's shipped build), deployed through the Universal Deployer"] + lines
    tx = {"calls": [c.wallet_form() for c in calls], "owner": _hex(me), "deploy": True, "expected": _hex(address)}
    return "Deploy this wallet's account", lines, tx, {"setup": setup, "expected": address, "owner": me}


def _split(amount: int) -> tuple[int, int]:
    from starknet_wallet.calls import split_u256
    return split_u256(amount)


def _build_owner_call(pid: str, info: dict, action: str, args: dict) -> tuple[str, list[str], dict, dict]:
    """One owner transaction for `action`: its title, the lines the owner page shows, the calls, and what the wait
    must record. Each call that adds power is queued while the account has a delay (the account's own rule:
    owner.power_adding); calls that take power away run at once."""
    _, owner, profiles, tokens, _, _, _ = _sn()
    wallet = info.get("wallet")
    if not wallet:
        raise EngineError("refused", "Deploy this wallet's account first (or record an existing one).")
    account = int(wallet, 16)
    native = _native()
    r = _checked_rpc(pid)
    listed = tokens.TOKENS[_spec().key]
    state = _call(owner.read_state, r, account, {s: k.address for s, k in listed.items()})
    me = _admin()
    if _hex(state["owner"]) != me.lower():
        raise EngineError("refused", f"This account's owner is {_hex(state['owner'])}, not your account {me}.")
    extra: dict = {}
    steps: list = []          # (OwnerCall, title, lines), in the order they run
    if action in ("pause", "unpause", "revoke_session"):
        title, lines = {"pause": ("Pause the account", ["The session key can send nothing until it is unpaused."]),
                        "unpause": ("Unpause the account", ["The session key can pay again, within its limits."]),
                        "revoke_session": ("Revoke the session key",
                                           ["The session key can send nothing until a new session is set."])}[action]
        steps.append((_call(owner.owner_call, account, action), title, lines))
    elif action == "session":
        title = "Set the session key"
        steps.append(_session_step(r, info, state, account, args, title))
    elif action == "apply":
        title = "Apply session limits"
        steps = _apply_steps(r, info, state, account, args, listed)
    elif action in ("add_recipient", "remove_recipient"):
        who = _account(args.get("address"), "the recipient")
        title = "Allow a recipient" if action == "add_recipient" else "Remove a recipient"
        name = args.get("name") if isinstance(args.get("name"), str) and args.get("name") else None
        steps.append((_call(owner.owner_call, account, action, who), title,
                      [f"{'Allow' if action == 'add_recipient' else 'Stop allowing'} {_hex(who)}"
                       + (f" ({name})" if name else "")]))
    elif action == "token_limits":
        k = _token(listed, args.get("symbol"))
        if k is None:
            raise EngineError("refused", f"Token limits are for {', '.join(listed)}.")
        step = _limits_step(account, k, _limit(args, "per_tx", k), _limit(args, "daily", k), state)
        if step is None:
            raise EngineError("refused", f"Those are the {k.symbol} limits already.")
        title = step[1]
        steps.append(step)
    elif action == "fee_limits":
        per = _strk(args.get("per_tx"), "the fee cap per transaction", allow_zero=True)
        day = _strk(args.get("daily"), "the daily fee cap", allow_zero=True)
        if (per == 0) != (day == 0) or per > day:
            raise EngineError("refused", "Set both fee caps (per transaction at most the daily one), or 0 and 0.")
        if (per, day) == (state["fee_per_tx"], state["fee_daily"]):
            raise EngineError("refused", "Those are the fee caps already.")
        lower = per <= state["fee_per_tx"] and day <= state["fee_daily"]
        title = f"{'Lower' if lower else 'Set'} the network fee caps"
        steps.append((_call(owner.owner_call, account, "lower_fee_limits" if lower else "set_fee_limits", per, day),
                      title, [f"Up to {_show(per)} {native.symbol} per transaction, {_show(day)} per UTC day" if per
                              else "No fees may be paid: the session key can send nothing"]))
    elif action == "guardian":
        g = _account(args.get("address") or "", "the guardian", allow_zero=True)
        title = "Set the guardian" if g else "Remove the guardian"
        steps.append((_call(owner.owner_call, account, "set_guardian", g), title,
                      [f"Guardian: {_hex(g)} (may pause and lower limits)" if g else "No guardian"]))
    elif action == "delay":
        d = args.get("seconds")
        if not isinstance(d, int) or isinstance(d, bool) or not 0 <= d <= MAX_DELAY_S:
            raise EngineError("refused", f"The delay is a whole number of seconds, at most {MAX_DELAY_S} (30 days).")
        title = "Change the owner delay"
        steps.append((_call(owner.owner_call, account, "set_delay", d), title,
                      [f"Changes that add power wait {d} seconds after they are queued" if d
                       else "Owner changes run at once (no delay)"]))
    elif action == "fund":
        amount = _strk(args.get("amount"), "the top-up")
        if amount > _strk(MAX_FUND_STRK, "the top-up"):
            raise EngineError("refused", f"Top up at most {MAX_FUND_STRK} {native.symbol} at once.")
        call = _call(owner.OwnerCall, native.address, "transfer", (account, *_split(amount)))
        title, lines = f"Send {native.symbol} to the account", [f"{_show(amount)} {native.symbol} to {wallet}"]
        tx = {"calls": [call.wallet_form()], "owner": me.lower(), "deploy": False, "expected": None}
        return title, lines, tx, extra
    elif action in ("withdraw", "send_token"):
        k = native if action == "withdraw" else _token(listed, args.get("symbol"))
        if k is None:
            raise EngineError("refused", f"Send one of {', '.join(listed)}.")
        amount = _amount(args.get("amount"), k.decimals, "the amount")
        to = _account(args.get("to") or me, "the recipient")
        call = _call(owner.owner_transfer, account, k.address, to, amount)
        title = f"{'Withdraw' if action == 'withdraw' else 'Send'} {k.symbol}"
        mine = _hex(to) == me.lower()
        steps.append((call, title, [f"Send {_show(amount, k.decimals)} {k.symbol} from the account ({wallet}) to "
                                    f"{_hex(to)}" + (" (your account)" if mine else ""),
                                    "The owner is not bound by the session limits or the recipient allowlist."]))
    elif action in ("run_queued", "cancel_queued"):
        qid = args.get("queued_id")
        if not isinstance(qid, int) or isinstance(qid, bool) or not 0 <= qid < state["queued_count"]:
            raise EngineError("refused", "No such queued change.")
        on_chain = _call(owner.read_queued, r, account, qid)
        if on_chain["executed"] or on_chain["cancelled"]:
            _call(profiles.forget_queued, pid, qid)
            raise EngineError("refused", "That queued change already ran or was cancelled.")
        if action == "cancel_queued":
            call = _call(owner.cancel_queued, account, qid)
            title, lines = "Cancel a queued change", [f"Queued change #{qid} will never run"]
            extra["forget_queued"] = qid
        else:
            known = _call(profiles.queued, pid).get(qid)
            if known is None:
                raise EngineError("refused", "This app did not queue that change, so it cannot rebuild it.")
            inner = _call(owner.OwnerCall, account, known["entrypoint"], tuple(known["calldata"]))
            if _call(owner.call_hash, inner) != on_chain["hash"]:
                raise EngineError("refused", "The recorded change does not match what the account queued.")
            now = _block_time(r)
            if now < on_chain["eta"]:
                raise EngineError("refused", f"Queued change #{qid} can run after "
                                             f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(on_chain['eta']))}.")
            call = _call(owner.execute_queued, qid, inner)
            title, lines = f"Run: {known['title']}", [f"Queued change #{qid}, now due"]
            extra.update({"forget_queued": qid, "ran": known["entrypoint"]})
        tx = {"calls": [call.wallet_form()], "owner": me.lower(), "deploy": False, "expected": None}
        return title, lines, tx, extra
    else:
        raise EngineError("bad_request", f"unknown action {action!r}")
    calls, queued, lines = [], [], []
    for call, step_title, step_lines in steps:
        lines += step_lines
        if state["delay"] and owner.power_adding(call, state["delay"]):
            queued.append({"entrypoint": call.entrypoint, "calldata": list(call.calldata), "title": step_title})
            call = _call(owner.queue, call)
        calls.append(call)
    if queued:
        extra["queued_of"] = queued
        what = "this change" if len(steps) == 1 else ", ".join(q["title"] for q in queued)
        lines.append(f"The account has a {state['delay']}-second delay: this QUEUES {what}. Run it from the panel "
                     "once the delay has passed.")
        if len(queued) == len(steps):
            title = f"Queue: {title}"
    if len(calls) > 1:
        lines.append(f"{len(calls)} calls in this one transaction; if any fails, none applies.")
    tx = {"calls": [c.wallet_form() for c in calls], "owner": me.lower(), "deploy": False, "expected": None}
    return title, lines, tx, extra


def _token(listed: dict, symbol: object):
    """The listed token named `symbol`, or None (also for a symbol that is not a string)."""
    return listed.get(symbol) if isinstance(symbol, str) else None


def _limit(args: dict, key: str, k) -> int:
    return _amount(args.get(key), k.decimals, f"the {k.symbol} {'per-payment' if key == 'per_tx' else 'daily'} limit",
                   allow_zero=True)


def _limits_step(account: int, k, per: int, day: int, state: dict):
    """The call that gives token `k` these limits, or None when they are its limits already. Lower on both counts:
    lower_token_limits (runs at once, also for the guardian); otherwise set_token_limits (adds power). The account
    takes (0, 0) for "off", otherwise both above 0 and per payment at most the daily limit."""
    owner = _sn()[1]
    if (per == 0) != (day == 0) or per > day:
        raise EngineError("refused", f"Set both {k.symbol} limits (per payment at most per day), or 0 and 0 to turn "
                                     f"{k.symbol} off.")
    cur = state["tokens"][k.symbol]
    if (per, day) == (cur["per_tx"], cur["daily"]):
        return None
    lower = per <= cur["per_tx"] and day <= cur["daily"]
    call = _call(owner.owner_call, account, "lower_token_limits" if lower else "set_token_limits", k.address, per, day)
    return (call, f"{'Lower' if lower else 'Set'} the {k.symbol} limits",
            [f"{k.symbol}: up to {_show(per, k.decimals)} per payment, {_show(day, k.decimals)} per UTC day" if per
             else f"{k.symbol}: the session key may no longer send it"])


def _session_step(r, info: dict, state: dict, account: int, args: dict, title: str):
    """set_session for this wallet's own key, valid for the length the panel sent. The account refuses a session
    while its fee caps are 0, and a queued session must outlast the delay it waits for."""
    owner = _sn()[1]
    key = info.get("session_address")
    if not isinstance(key, str):
        raise EngineError("refused", "This wallet has no session key.")
    if not (state["fee_per_tx"] and state["fee_daily"]):
        raise EngineError("refused", "The account has no network fee caps, so it takes no session. Set the fee caps "
                                     "first.")
    seconds, length = _session_seconds(args)
    if state["delay"] and seconds <= state["delay"]:
        raise EngineError("refused", f"The session must last longer than the account's {state['delay']}-second delay: "
                                     "it is queued first.")
    expiry = _block_time(r) + seconds
    return (_call(owner.owner_call, account, "set_session", int(key, 16), expiry), title,
            [f"Session key {key} (this wallet's own), valid for {length}, until "
             f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(expiry))}"])


def _apply_steps(r, info: dict, state: dict, account: int, args: dict, listed: dict) -> list:
    """`apply`, the panel's session card (as on Ethereum): the session renewed, then the native asset's limits and
    each listed token's, where they differ from the account's now."""
    native = _native()
    per, day = _strk(args.get("per_tx"), "the per-payment limit"), _strk(args.get("daily"), "the daily limit")
    if per > day:
        raise EngineError("refused", "The per-payment limit cannot be above the daily limit.")
    steps = [_session_step(r, info, state, account, args, "Set the session key")]
    step = _limits_step(account, native, per, day, state)
    if step is not None:
        steps.append(step)
    raw = args.get("tokens") or []
    if not isinstance(raw, list):
        raise EngineError("bad_request", "tokens must be a list")
    seen = set()
    for t in raw:
        k = _token(listed, t.get("symbol")) if isinstance(t, dict) else None
        if k is None or k is native or k.symbol in seen:
            raise EngineError("refused", f"Token limits are for {', '.join(s for s in listed if listed[s] is not native)}.")
        seen.add(k.symbol)
        step = _limits_step(account, k, _limit(t, "per_tx", k), _limit(t, "daily", k), state)
        if step is not None:
            steps.append(step)
    return steps


def op_chain_begin(params: dict, event) -> dict:
    adm = _admin_mod()
    pid, action = adm._id(params), adm._str(params, "action", 40)
    action = ACTION_NAMES.get(action, action)
    args = params.get("args") or {}
    if not isinstance(args, dict):
        raise EngineError("bad_request", "args must be an object")
    info = _mine(pid)
    if action == "deploy":
        title, lines, tx, extra = _build_deploy(pid, info, args)
    else:
        title, lines, tx, extra = _build_owner_call(pid, info, action, args)
    tx = {"starknet": True, "chainId": _chain_id(), "chain_name": _spec().name, **tx}
    try:
        a = BRIDGE.register(title, lines, tx, {"id": pid, "action": action, "via": "browser", "admin": _admin(),
                                               **extra})
    except ValueError as e:
        raise EngineError("refused", str(e)) from None
    url = BRIDGE.url(a.token)
    return {**a.public(), "id": pid, "url": url, "opened": adm._open(url)}


def _check_receipt(a) -> None:
    """Settle a sent transaction from the engine's own RPC: final once the node has accepted it on L2."""
    _, _, _, _, _, _, rpc_error = _sn()
    try:
        (receipt,) = _rpc(a.meta.get("id")).receipts([a.hash])
    except (rpc_error, EngineError, ValueError):
        return
    if not isinstance(receipt, dict) or receipt.get("finality_status") not in SETTLED:
        return
    ok = receipt.get("execution_status") == "SUCCEEDED"
    expected = a.meta.get("expected")
    BRIDGE.settle(a.token, ok, _hex(expected) if ok and isinstance(expected, int) else None,
                  None if ok else str(receipt.get("revert_reason") or "The transaction reverted.")[:200])


def _deployed(a) -> dict:
    """Trust the page for nothing: the account at the computed address must be this build, owned by the admin, with
    exactly the setup that was shown. Then it is recorded and the signer's copy of the session follows it."""
    _, owner, profiles, _, _, _, _ = _sn()
    pid = a.meta["id"]
    r = _checked_rpc(pid)
    address, setup, me = a.meta["expected"], a.meta["setup"], a.meta["owner"]
    problems = _call(owner.check_deployment, r, address, me, setup)
    if problems:
        raise EngineError("refused", "The deployed account is not as built: " + " ".join(problems))
    _call(profiles.record_wallet, pid, _hex(address), _hex(me), _chain_id())
    try:   # the on-chain views read the account's events from here instead of searching for its deploy block
        (receipt,) = r.receipts([a.hash])
        profiles.remember_deploy_block(pid, _hex(address), _chain_id(), int(receipt["block_number"]))
    except Exception:   # noqa: BLE001 - optional: the views find the block themselves
        pass
    return {"wallet": _hex(address), "owner": _hex(me), "chain_id": _chain_id()}


def _record_queued(a) -> list[dict]:
    """The ids the account gave the changes this transaction queued: for each, the newest queued call with its hash
    that has not run and was not matched to another change of the same transaction."""
    _, owner, profiles, _, _, _, _ = _sn()
    pid = a.meta["id"]
    account = int(_mine(pid)["wallet"], 16)
    r = _rpc(pid)
    (count,) = _call(r.view, account, "queued_count")[:1]
    ids = range(count - 1, max(-1, count - 1 - MAX_QUEUE_SCAN), -1)
    read: dict[int, dict] = {}
    out = []
    for q in a.meta["queued_of"]:
        want = _call(owner.call_hash, _call(owner.OwnerCall, account, q["entrypoint"], tuple(q["calldata"])))
        for qid in ids:
            got = read.get(qid)
            if got is None:
                got = read[qid] = _call(owner.read_queued, r, account, qid)
            if got.get("taken"):
                continue
            if got["hash"] == want and not got["executed"] and not got["cancelled"]:
                got["taken"] = True
                _call(profiles.remember_queued, pid, qid, q["entrypoint"], q["calldata"], q["title"])
                out.append({"queued_id": qid, "eta": got["eta"], "title": q["title"],
                            "eta_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(got["eta"]))})
                break
        else:
            raise EngineError("refused", f"The change was queued, but the account's queue does not show it: "
                                         f"{q['title']}.")
    return out


def op_chain_wait(params: dict, event) -> dict:
    """Blocks until the page reports something new or the engine's RPC settles the sent transaction. Returns the
    action; for a deployment, also the checked account recorded in the profile."""
    adm = _admin_mod()
    _, _, profiles, _, _, _, rpc_error = _sn()
    token = adm._str(params, "token", 64)
    seen = params.get("seen", -1)
    if not isinstance(seen, int) or isinstance(seen, bool):
        raise EngineError("bad_request", "seen must be an integer")
    current = adm._my_action(token)
    if current is None:
        raise EngineError("no_action", "That owner action is gone. Start it again.")
    a = BRIDGE.wait(token, seen, adm.RECEIPT_CHECK_S if current.state == "sent" else adm.WAIT_SLICE_S)
    if a is None:
        raise EngineError("no_action", "That owner action is gone. Start it again.")
    if a.state == "sent":
        _check_receipt(a)       # the page reports only the hash: the result always comes from the engine's RPC
    if a.state in FINAL:
        _payments()._invalidate()
    out = {**a.public(), "id": a.meta.get("id"), "action": a.meta.get("action"), "recorded": None, "record_error": None}
    if a.state != "confirmed" or a.meta.get("recorded"):
        return out
    pid, action = a.meta["id"], a.meta.get("action")
    if action == "deploy":
        try:
            out["recorded"] = _deployed(a)
        except (EngineError, profiles.ProfileError, OSError, rpc_error) as e:
            out["record_error"] = f"{e} Nothing was recorded."     # checked again at the next wait
            return out
    a.meta["recorded"] = True
    out["queued"] = None
    try:
        queued = a.meta.get("queued_of") or []
        if queued:
            out["queued"] = _record_queued(a)
        if a.meta.get("forget_queued") is not None:
            _call(profiles.forget_queued, pid, a.meta["forget_queued"])
        if action == "pause":
            profiles.freeze(pid, by="admin on-chain")
        elif (action == "unpause" and not any(q["entrypoint"] == "unpause" for q in queued)) \
                or a.meta.get("ran") == "unpause":
            profiles.unfreeze_local(pid)        # only once the account is unpaused: a queued unpause has not run
        if action not in NO_SIGNER_CHANGE:
            # the signer's copy of the session (STRK limits, expiry) is re-read from the account after any change
            # that can touch it (a change only queued leaves it as it was); payments never re-read it themselves
            out["signer"] = _sync_signer_session(pid)
    except (EngineError, profiles.ProfileError, OSError, rpc_error) as e:
        out["record_error"] = f"The transaction was mined, but: {e}"
    return out


def chain_details(pid: str) -> dict:
    """The account's on-chain settings, balances, queued calls and allowlist (starknet_views.details), with the address
    book's names (admin.chain.details, and pw.chain.details for a session's own wallet)."""
    from . import starknet_views
    adm = _admin_mod()
    info = adm._pw()[2].describe(pid)
    out = starknet_views.details(pid, info)
    book, book_error = adm._address_book(pid)
    names = {e["address"].lower(): e["name"] for e in book}
    out["allowlist"]["entries"] = [{"address": a, "name": names.get(a.lower())} for a in out["allowlist"].pop("addresses")]
    out["address_book_error"] = book_error
    out["rpc_host"] = _rpc_view()["host"]
    return out


def op_chain_details(params: dict, event) -> dict:
    adm = _admin_mod()
    pid = adm._id(params)
    _mine(pid)
    return chain_details(pid)


# ---------------------------------------------------------------- verified reads (admin.chain.verify)
# per Starknet network: the newest block already linked to a block settled on Ethereum (verified.read_account)
_LINKED: dict[str, dict] = {}


def _l1_url() -> str:
    import os
    return os.environ.get(L1_RPC_ENV) or _sn()[0].DEFAULT_RPC_URL


def _site(host: str | None) -> str:
    """The last two labels of a host name: two URLs of one provider usually share them (a hint, not a proof)."""
    return ".".join((host or "").lower().rstrip(".").split(".")[-2:])


def op_chain_verify(params: dict, event) -> dict:
    """The account's settings and balances from a storage proof (verified.read_account): every value bound to a block
    hash, and that block linked through parent hashes to the block the Starknet core contract on Ethereum records.
    The RPC's plain answers at the same block are compared with the proof: any difference is listed. When Ethereum
    cannot be read, the proof is still checked against the RPC's own block and the reply says it is not linked."""
    from urllib.parse import urlsplit
    from policy_wallet.rpc import Rpc
    from starknet_wallet import anchor as anchor_mod, proofs, verified
    _, owner, _, tokens, _, _, rpc_error = _sn()
    adm = _admin_mod()
    pid = adm._id(params)
    info = _mine(pid)
    wallet = info.get("wallet")
    if not wallet:
        raise EngineError("refused", "This wallet has no account yet.")
    account = int(wallet, 16)
    listed = tokens.TOKENS[_spec().key]
    addrs = {s: k.address for s, k in listed.items()}
    book, book_error = adm._address_book(pid)
    names = {}
    for e in book:
        try:
            names.setdefault(int(e["address"], 16), e["name"])
        except ValueError:
            continue
    recipients = tuple(names)
    r = _checked_rpc(pid)
    l1_url = _l1_url()
    l1_host = urlsplit(l1_url).hostname
    anchor, link_error = None, None
    eth = None
    try:
        eth = Rpc(l1_url)
        anchor = anchor_mod.read_anchor(eth, _chain_id())
    except (anchor_mod.AnchorError, ValueError, OSError) as e:
        link_error = str(e)
    finally:
        if eth is not None:
            eth.close()
    try:
        v = verified.read_account(r, account, addrs, recipients, anchor=anchor,
                                  linked=_LINKED.setdefault(_chain_id(), {}))
    except proofs.ProofError as e:
        return {"wallet": wallet, "ok": False, "proof_error": str(e), "rpc_host": _rpc_view()["host"]}
    except rpc_error as e:
        if e.transport or e.unreached:
            raise EngineError("rpc", f"RPC: {e}") from None
        raise EngineError("rpc", f"The RPC serves no storage proof for this account ({e}). Verified reads need a "
                          "node that answers starknet_getStorageProof (Pathfinder, Juno; not starknet-devnet).") from None
    at = {"block_number": v.block_number}
    plain = _call(owner.read_state, r, account, addrs, recipients, block=at)
    balances = _call(r.views, *[(k.address, "balance_of", account) for k in listed.values()], block=at)
    mismatches = []
    for key in ("owner", "guardian", "session_key", "session_expiry", "paused", "fee_per_tx", "fee_daily", "delay",
                "queued_count"):
        if plain[key] != getattr(v, key):
            mismatches.append(key)
    for (sym, row), bal in zip(v.tokens.items(), balances):
        for key in ("per_tx", "daily"):
            if plain["tokens"][sym][key] != row[key]:
                mismatches.append(f"{sym} {key}")
        if bal[0] + (bal[1] << 128) != row["balance"]:
            mismatches.append(f"{sym} balance")
    for rcp, allowed in v.recipients.items():
        if plain["recipients"][rcp] != allowed:
            mismatches.append(f"allowlist entry {_hex(rcp)}")
    expected_class = owner.account_class()[0]
    show = lambda units, k: _show(units, k.decimals)   # noqa: E731
    return {
        "wallet": wallet, "ok": not mismatches and v.deployed and v.class_hash == expected_class,
        "rpc_host": _rpc_view()["host"], "block": v.block_number, "block_hash": _hex(v.block_hash),
        "block_time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(v.timestamp)),
        "linked": None if anchor is None else {
            "settled_block": anchor.block_number, "ethereum_block": anchor.l1_block, "ethereum_host": l1_host,
            "ethereum_verified": anchor.l1_verified,
            "same_provider": _site(l1_host) == _site(urlsplit(_rpc_url()).hostname)},
        "link_error": link_error,
        "deployed": v.deployed, "class_hash": _hex(v.class_hash), "class_is_this_build": v.class_hash == expected_class,
        "nonce": v.nonce, "owner": _hex(v.owner), "guardian": _hex(v.guardian) if v.guardian else None,
        "session_key": _hex(v.session_key), "session_expires": v.session_expiry,
        "session_expires_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(v.session_expiry))
        if v.session_expiry else None,
        "paused": v.paused, "fee_per_tx": _show(v.fee_per_tx), "fee_daily": _show(v.fee_daily), "delay": v.delay,
        "queued_count": v.queued_count, "unit": _native().symbol,
        "tokens": [{"symbol": s, "per_tx": show(row["per_tx"], listed[s]), "daily": show(row["daily"], listed[s]),
                    "balance": show(row["balance"], listed[s])} for s, row in v.tokens.items()],
        "recipients": [{"address": _hex(a), "name": names[a], "allowed": ok} for a, ok in v.recipients.items()],
        "address_book_error": book_error, "mismatches": mismatches,
    }


OPS = {
    "admin.rpc.set": op_rpc_set,
    "admin.rpc.reset": op_rpc_reset,
    "admin.list": op_list,
    "admin.status": op_status,
    "admin.create": op_create,
    "admin.wallet.use": op_wallet_use,
    "admin.chain.begin": op_chain_begin,
    "admin.chain.wait": op_chain_wait,
    "admin.chain.details": op_chain_details,
    "admin.chain.verify": op_chain_verify,
}
# admin.py's own op runs unchanged: it does not depend on the chain (files under this chain's own data folder, the
# owner page's open / cancel, the session address book whose addresses follow core.chain)
SHARED = frozenset({"admin.activate", "admin.archive", "admin.delete", "admin.freeze", "admin.unfreeze",
                    "admin.session_book.add", "admin.session_book.remove", "admin.chain.open", "admin.chain.cancel"})
NAMES = {"admin.adopt": "Importing a single-wallet setup is", "admin.private.add": "Private payments are",
         "admin.private.remove": "Private payments are"}


def op(name: str, ethereum_op):
    """The op `name` as it runs on Starknet."""
    if name in OPS:
        return _closing_rpcs(OPS[name])
    if name in SHARED:
        return ethereum_op
    return unavailable(NAMES.get(name, f"{name} is"))
