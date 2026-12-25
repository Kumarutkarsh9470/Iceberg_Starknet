# TUNABLE PARAMETERS
MAX_SESSION_DAYS = 365            # longest session the admin panel sets on the account (as on Ethereum)
MAX_FUND_STRK = "500"             # largest STRK top-up the panel builds (guards against a mistyped amount)
DEFAULT_FEE_PER_TX = "1"          # STRK the account may pay in network fees per session transaction. The signer bounds
                                  # a transaction's fee at 1.5x the estimated amounts at 2x the estimated prices
                                  # (starknet_wallet/tx.py); a devnet transfer's bound is far below 0.1 STRK
DEFAULT_FEE_DAILY = "10"          # ... and per UTC day
MAX_QUEUE_SCAN = 16               # after a queue_call is mined, the newest queued ids searched for it
SETTLED = ("ACCEPTED_ON_L2", "ACCEPTED_ON_L1")   # finality at which a receipt's execution status is final
STARKNET_RPC_PRESETS = (          # (id, label, url) offered in the panel; any other http(s) URL can be typed
    ("devnet", "Local starknet-devnet (127.0.0.1:5050)", "http://127.0.0.1:5050/rpc"),
)

"""Admin ops on Starknet: the IcebergAccount's owner actions, signed in the owner's own Starknet wallet (Argent X,
Braavos) on the owner page (owner_bridge.py), and the Starknet wallet files (starknet_wallet/profiles.py).

admin.py dispatches here when this process runs on Starknet (core.chain); the op names, parameters and replies are
the same as on Ethereum where the two chains share the idea. Ops that do not depend on the chain (activate,
archive, delete, freeze, unfreeze, the session address book, open and cancel an owner action) run admin.py's own
code over this chain's own data folder. Ops for what Starknet does not have here (private payments, the legacy
single-wallet import) are refused with the chain's name.

    admin.rpc.set / reset          a Starknet RPC: it must answer as Starknet Sepolia. No public endpoint is preset,
                                   so nobody is sent a request before the admin chooses one
    admin.list                     wallets, the active one, the RPC, whether the shipped build can be deployed
    admin.create {label, password} a new wallet with its own Stark session key
    admin.status {id}              signer policy from disk and the account's settings through the RPC
    admin.wallet.use {id, address} record an existing IcebergAccount after checking its class and owner on-chain
    admin.chain.begin {id, action, args}
        deploy      {per_tx, daily, days, recipients, tokens, fee_per_tx, fee_daily, guardian, fund}: one owner
                    transaction deploys the account through the Universal Deployer with the whole setup (and funds it)
        pause, unpause, revoke_session, session {days}, add_recipient / remove_recipient {address},
        token_limits {symbol, per_tx, daily}, fee_limits {per_tx, daily}, guardian {address}, delay {seconds},
        fund {amount}, run_queued / cancel_queued {queued_id}
    admin.chain.wait {token, seen} the engine settles a sent transaction from its own RPC's receipt, then checks what
                                   it changed: a deployment is recorded only when the account at the computed
                                   address has this build's class, this owner and exactly this setup
    admin.chain.details {id}       the account's settings, balances and allowlist read from the chain (starknet_views)

The account's rules decide what the owner may do; the engine only builds calls and reads the result. While the
account has a delay, a call that adds power is queued (queue_call) and run from the panel once it is due
(run_queued). Only the owner's wallet holds the owner key.
"""

import contextvars
import functools
import re
import time
from decimal import Decimal

from core import chain

from . import EngineError
from .owner_bridge import BRIDGE, FINAL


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
    t = _sn()[3]
    native = _native()
    return [{"symbol": s, "address": _hex(k.address), "decimals": k.decimals, "native": k is native}
            for s, k in t.TOKENS[_spec().key].items()]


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
        "queued": [{"id": k, "title": v["title"]} for k, v in sorted(_call(profiles.queued, pid).items())],
    }
    wallet = info.get("wallet")
    if not wallet:
        return out
    try:
        r = _rpc(pid)
        listed = {s: k.address for s, k in tokens.TOKENS[_spec().key].items()}
        state = owner.read_state(r, int(wallet, 16), listed)
        session = str(info.get("session_address") or "").lower()
        out["chain"] = {
            "owner": _hex(state["owner"]), "guardian": _hex(state["guardian"]) if state["guardian"] else None,
            "session_key": _hex(state["session_key"]) if state["session_key"] else None,
            "session_is_this_wallet": bool(session) and _hex(state["session_key"]) == session,
            "session_expires": state["session_expiry"] or None, "paused": state["paused"],
            "fee_per_tx": _show(state["fee_per_tx"]), "fee_daily": _show(state["fee_daily"]),
            "fee_spent_today": _show(state["fee_spent_today"]), "delay": state["delay"],
            "queued_count": state["queued_count"],
            "tokens": [{"symbol": s, "per_tx": _show(v["per_tx"], tokens.TOKENS[_spec().key][s].decimals),
                        "daily": _show(v["daily"], tokens.TOKENS[_spec().key][s].decimals),
                        "spent_today": _show(v["spent_today"], tokens.TOKENS[_spec().key][s].decimals)}
                       for s, v in state["tokens"].items()],
        }
    except (rpc_error, ValueError, OSError, EngineError) as e:
        out["rpc_error"] = str(e)
    return out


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
    days = args.get("days")
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_SESSION_DAYS:
        raise EngineError("refused", f"The session lasts 1 to {MAX_SESSION_DAYS} days.")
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
    expiry = _block_time(r) + days * 86400
    lines.append(f"Session key {session} (this wallet's own), valid until "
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
    if action in ("pause", "unpause", "revoke_session"):
        call = _call(owner.owner_call, account, action)
        title, lines = {"pause": ("Pause the account", ["The session key can send nothing until it is unpaused."]),
                        "unpause": ("Unpause the account", ["The session key can pay again, within its limits."]),
                        "revoke_session": ("Revoke the session key",
                                           ["The session key can send nothing until a new session is set."])}[action]
    elif action == "session":
        days = args.get("days")
        if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_SESSION_DAYS:
            raise EngineError("refused", f"The session lasts 1 to {MAX_SESSION_DAYS} days.")
        expiry = _block_time(r) + days * 86400
        call = _call(owner.owner_call, account, "set_session", int(info["session_address"], 16), expiry)
        title = "Set the session key"
        lines = [f"Session key {info['session_address']} (this wallet's own), valid until "
                 f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(expiry))}"]
    elif action in ("add_recipient", "remove_recipient"):
        who = _account(args.get("address"), "the recipient")
        call = _call(owner.owner_call, account, action, who)
        title = "Allow a recipient" if action == "add_recipient" else "Remove a recipient"
        lines = [f"{'Allow' if action == 'add_recipient' else 'Stop allowing'} {_hex(who)}"]
    elif action == "token_limits":
        k = listed.get(args.get("symbol"))
        if k is None:
            raise EngineError("refused", f"Token limits are for {', '.join(listed)}.")
        per = _amount(args.get("per_tx"), k.decimals, "the per-payment limit", allow_zero=True)
        day = _amount(args.get("daily"), k.decimals, "the daily limit", allow_zero=True)
        cur = state["tokens"][k.symbol]
        lower = per <= cur["per_tx"] and day <= cur["daily"] and (per, day) != (cur["per_tx"], cur["daily"])
        call = _call(owner.owner_call, account, "lower_token_limits" if lower else "set_token_limits", k.address, per, day)
        title = f"{'Lower' if lower else 'Set'} the {k.symbol} limits"
        lines = [f"{k.symbol}: up to {_show(per, k.decimals)} per payment, {_show(day, k.decimals)} per UTC day"
                 if per else f"{k.symbol}: the session key may no longer send it"]
    elif action == "fee_limits":
        per = _strk(args.get("per_tx"), "the fee cap per transaction", allow_zero=True)
        day = _strk(args.get("daily"), "the daily fee cap", allow_zero=True)
        lower = (per <= state["fee_per_tx"] and day <= state["fee_daily"]
                 and (per, day) != (state["fee_per_tx"], state["fee_daily"]))
        call = _call(owner.owner_call, account, "lower_fee_limits" if lower else "set_fee_limits", per, day)
        title = f"{'Lower' if lower else 'Set'} the network fee caps"
        lines = [f"Up to {_show(per)} {native.symbol} per transaction, {_show(day)} per UTC day" if per
                 else "No fees may be paid: the session key can send nothing"]
    elif action == "guardian":
        g = _account(args.get("address") or "", "the guardian", allow_zero=True)
        call = _call(owner.owner_call, account, "set_guardian", g)
        title = "Set the guardian" if g else "Remove the guardian"
        lines = [f"Guardian: {_hex(g)} (may pause and lower limits)" if g else "No guardian"]
    elif action == "delay":
        d = args.get("seconds")
        if not isinstance(d, int) or isinstance(d, bool) or d < 0:
            raise EngineError("refused", "The delay is a whole number of seconds.")
        call = _call(owner.owner_call, account, "set_delay", d)
        title = "Change the owner delay"
        lines = [f"Changes that add power wait {d} seconds after they are queued" if d
                 else "Owner changes run at once (no delay)"]
    elif action == "fund":
        amount = _strk(args.get("amount"), "the top-up")
        if amount > _strk(MAX_FUND_STRK, "the top-up"):
            raise EngineError("refused", f"Top up at most {MAX_FUND_STRK} {native.symbol} at once.")
        call = _call(owner.OwnerCall, native.address, "transfer", (account, *_split(amount)))
        title, lines = f"Send {native.symbol} to the account", [f"{_show(amount)} {native.symbol} to {wallet}"]
        tx = {"calls": [call.wallet_form()], "owner": me.lower(), "deploy": False, "expected": None}
        return title, lines, tx, extra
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
    else:
        raise EngineError("bad_request", f"unknown action {action!r}")
    if action not in ("run_queued", "cancel_queued") and state["delay"] and owner.power_adding(call, state["delay"]):
        extra["queued_of"] = {"entrypoint": call.entrypoint, "calldata": list(call.calldata), "title": title}
        lines = lines + [f"The account has a {state['delay']}-second delay: this QUEUES the change. Run it from the "
                         "panel once the delay has passed."]
        call, title = _call(owner.queue, call), f"Queue: {title}"
    tx = {"calls": [call.wallet_form()], "owner": me.lower(), "deploy": False, "expected": None}
    return title, lines, tx, extra


def op_chain_begin(params: dict, event) -> dict:
    adm = _admin_mod()
    pid, action = adm._id(params), adm._str(params, "action", 40)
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


def _record_queued(a) -> dict:
    """The id the account gave a queued change: the newest queued call with its hash that has not run."""
    _, owner, profiles, _, _, _, _ = _sn()
    pid, q = a.meta["id"], a.meta["queued_of"]
    account = int(_mine(pid)["wallet"], 16)
    r = _rpc(pid)
    inner = _call(owner.OwnerCall, account, q["entrypoint"], tuple(q["calldata"]))
    want = _call(owner.call_hash, inner)
    (count,) = _call(r.view, account, "queued_count")[:1]
    for qid in range(count - 1, max(-1, count - 1 - MAX_QUEUE_SCAN), -1):
        got = _call(owner.read_queued, r, account, qid)
        if got["hash"] == want and not got["executed"] and not got["cancelled"]:
            _call(profiles.remember_queued, pid, qid, q["entrypoint"], q["calldata"], q["title"])
            return {"queued_id": qid, "eta": got["eta"]}
    raise EngineError("refused", "The change was queued, but the account's queue does not show it.")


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
    try:
        if a.meta.get("queued_of"):
            out["recorded"] = _record_queued(a)
        if a.meta.get("forget_queued") is not None:
            _call(profiles.forget_queued, pid, a.meta["forget_queued"])
        if action == "pause":
            profiles.freeze(pid, by="admin on-chain")
        elif action == "unpause" or a.meta.get("ran") == "unpause":
            profiles.unfreeze_local(pid)
        if not a.meta.get("queued_of") and action not in ("fund", "add_recipient", "remove_recipient"):
            # the signer's copy of the session (STRK limits, expiry) is re-read from the account after any change
            # that can touch it; payments never re-read it themselves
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
