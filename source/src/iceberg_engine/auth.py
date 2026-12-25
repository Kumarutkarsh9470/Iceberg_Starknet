# TUNABLE PARAMETERS
ADMIN_DIR = "admin"                # under root(): the admin's own files (address book)
LOGIN_WAIT_SLICE_S = 25            # auth.admin.wait blocks at most this long per call (the UI calls again)
MAX_TOKEN_CHARS = 64
ADMIN_IDLE_TIMEOUT_S = 15 * 60     # an admin login with no admin op for this long is logged out (audit C-V04)

"""Who is using the app: nobody (login page), the ADMIN, or one SESSION (an IcebergAccount's session key).

    admin    logs in by signing SNIP-12 typed data in their Starknet wallet (Argent X, Braavos) on this computer's
             browser (owner_bridge's loopback page); the engine asks the admin's account contract through the RPC
             whether the signature is its own (auth_starknet.py, which also says what that trusts). Any account with
             a valid signature logs in, and the top bar shows that account. No account is remembered between
             logins. Each account sees only its own wallets (admin.py, profiles.belongs_to), its own address book
             (admin_folder), its own default off-chain rules and ledger (admin/<address>/; signer_data/rules.json is
             only the template a new account starts from), its own RPC choice (policy_wallet/config.py rpc_scope)
             and the runs of its own wallets (iceberg_engine._record_filter). The admin cannot run requests or
             approve payments.
    session  logs in with a wallet's name and its session-key password (payments.op_login). It runs requests,
             approves its payments, edits its own off-chain rules and address book, and sees its own runs only.

The role is checked here for every op (ROLE_OPS), so a UI bug cannot reach an op of the other role. Logging in as
one logs the other out.
"""

import threading
import time
from pathlib import Path

import at_rest
from core import chain as _chain

from . import EngineError, _str

PUBLIC = frozenset({
    "status", "models.start", "auth.status", "auth.admin.begin", "auth.admin.wait", "auth.admin.open",
    "auth.admin.cancel", "auth.logout",
    "pw.status", "pw.overview", "pw.login", "pw.logout",
})
SESSION = frozenset({
    "run", "run.stop", "samples", "history.list", "history.get", "history.traces",
    "rules.list", "rules.preview", "rules.propose", "rules.confirm", "rules.reject",
    "pw.approve", "pw.retry", "pw.decline", "pw.dismiss", "pw.freeze", "pw.book.add", "pw.book.remove", "pw.chain.details",
    "pw.payments.chain",
    "gmail.status", "gmail.mock", "gmail.connect", "gmail.disconnect", "gmail.import_credentials",
})
ADMIN = frozenset({
    "history.list", "history.get", "history.traces", "rules.list", "rules.preview", "rules.propose", "rules.confirm",
    "rules.reject", "admin.book.add", "admin.book.remove",
})   # plus every "admin.*" op


class _State:
    def __init__(self):
        self.lock = threading.RLock()
        self.admin: str | None = None      # the logged-in admin: 0x + 64 lowercase hex (core.chain canonical form)
        self.admin_seen = 0.0              # time.monotonic() of the admin's last op (idle timeout)
        self.ended: str | None = None      # why the last admin login ended on its own ("idle"); shown once


_A = _State()


def _payments():
    from . import payments
    return payments


def role() -> str | None:
    if _payments()._P.use:
        return "session"
    if _A.admin and not _A.admin_seen:   # set without a login (tests, restored state): start the clock now
        _A.admin_seen = time.monotonic()
    if _A.admin and time.monotonic() - _A.admin_seen > ADMIN_IDLE_TIMEOUT_S:
        _end_admin()   # idle: the next op finds nobody logged in, and anything this login left open is canceled
        _A.ended = "idle"
    return "admin" if _A.admin else None


def session_id() -> str | None:
    return _payments()._P.login if _payments()._P.use else None


def check(op: str) -> None:
    """Refuse an op the current role may not call. Ops not listed anywhere are refused for everyone."""
    if op in PUBLIC or (op.startswith("conv.") and role() == "session"):
        return
    r = role()
    allowed = (SESSION if r == "session" else ADMIN if r == "admin" else frozenset())
    if op in allowed or (r == "admin" and op.startswith("admin.")):
        if r == "admin":
            _A.admin_seen = time.monotonic()
        return
    if r is None:
        raise EngineError("login_required", "Log in first: as the admin, or to a session.")
    raise EngineError("forbidden", f"Not available when logged in as {'a session' if r == 'session' else 'the admin'}.")


def _end_admin() -> None:
    """Forget the admin login and everything it left open: owner transactions not yet sent are canceled, so nothing
    started by this login can still be signed after it. A transaction already sent keeps its receipt watch."""
    from .owner_bridge import BRIDGE
    with _A.lock:
        was, _A.admin, _A.admin_seen = _A.admin, None, 0.0
    for a in BRIDGE.open_actions():
        if a.state != "sent":
            BRIDGE.cancel(a.token)
    if was:
        # A rule change proposed but not accepted lives only in the cached security module: drop it, so the next
        # login of this account does not find it waiting.
        from . import _S
        with _S.sm_lock:
            _S.security_module, _S.security_key = None, None


def on_session_login() -> None:
    """payments.op_login: a session login ends an admin login."""
    _end_admin()


# ---------------------------------------------------------------- the admin's own files

def admin_folder():
    """The logged-in admin account's own files (address book): admin/<account, lower case>/. Each account has its
    own; a book written before accounts were separated (directly in admin/) is no longer shown to any of them.
    With nobody logged in: admin/ itself (no admin op is reachable then; the default security scope reads it)."""
    from policy_wallet import config
    base = config.root() / ADMIN_DIR
    who = _A.admin if role() == "admin" else None
    return base / who.lower() if who else base


# ---------------------------------------------------------------- admin login (the owner wallet's signature)

def op_admin_begin(params: dict, event) -> dict:
    from . import auth_starknet
    return auth_starknet.op_admin_begin(params, event)


def op_admin_open(params: dict, event) -> dict:
    from .admin import _open
    from .owner_bridge import BRIDGE, FINAL
    a = BRIDGE.get(_str(params, "token", max_len=MAX_TOKEN_CHARS))
    if a is None or a.state in FINAL or a.meta.get("action") != "login":
        raise EngineError("refused", "That login attempt is finished. Start it again.")
    return {"opened": _open(BRIDGE.url(a.token))}


def op_admin_cancel(params: dict, event) -> dict:
    from .owner_bridge import BRIDGE
    a = BRIDGE.get(_str(params, "token", max_len=MAX_TOKEN_CHARS))
    if a is not None and a.meta.get("action") == "login":
        BRIDGE.cancel(a.token)
    return {"ok": True}


def op_admin_wait(params: dict, event) -> dict:
    """Blocks until the login page reports. On a valid signature: logged in as admin, as the account that signed."""
    from . import auth_starknet
    from .owner_bridge import BRIDGE
    token = _str(params, "token", max_len=MAX_TOKEN_CHARS)
    seen = params.get("seen", -1)
    if not isinstance(seen, int) or isinstance(seen, bool):
        raise EngineError("bad_request", "seen must be an integer")
    a = BRIDGE.get(token)
    if a is None or a.meta.get("action") != "login":
        raise EngineError("no_action", "That login attempt is gone. Start it again.")
    a = BRIDGE.wait(token, seen, LOGIN_WAIT_SLICE_S)
    if a is None:
        raise EngineError("no_action", "That login attempt is gone. Start it again.")
    out = {**a.public(), "logged_in": False}
    if a.state != "signed" or a.meta.get("used"):
        return out
    a.meta["used"] = True                    # one signature, one login
    who = auth_starknet.verify(a)
    if a.account and a.account.lower() != who.lower():
        raise EngineError("refused", "The signature is not from the connected account.")
    with _A.lock:
        _payments()._logout("logged in as admin")
        _A.admin, _A.admin_seen = who, time.monotonic()
    auth_starknet.after_login(a)
    return {**out, "logged_in": True, "auth": status()}


def _rpc_scope() -> str | None:
    """Whose RPC choice applies: the admin who signed; for a session, the admin who made its wallet (there is no
    public default)."""
    who = _A.admin
    if who or session_id() is None:
        return who
    try:
        from policy_wallet import profiles
        info = profiles.describe(session_id())
    except Exception:   # noqa: BLE001 - wallet folder gone: no RPC choice
        return None
    admin = info.get("admin")
    return admin if isinstance(admin, str) else None


def _hook_rpc_scope() -> None:
    """Whose RPC choice applies (policy_wallet/config.py rpc_scope): _rpc_scope."""
    try:
        from policy_wallet import config
    except ModuleNotFoundError:
        return
    config.rpc_scope = _rpc_scope


_hook_rpc_scope()


def owner_folder(pid: str) -> "Path | None":
    """admin/<address>/ of the account that owns wallet `pid` (its on-chain owner, else its creating admin), or None."""
    from policy_wallet import config, profiles
    try:
        info = profiles.describe(pid)
    except Exception:   # noqa: BLE001 - wallet folder gone
        return None
    who = info.get("owner") or info.get("admin")
    return config.root() / ADMIN_DIR / who.lower() if isinstance(who, str) else None


def op_logout(params: dict, event) -> dict:
    _end_admin()
    _payments()._logout("logged out")
    return status()


def status() -> dict:
    r = role()
    out = {"role": r, "admin": _A.admin if r == "admin" else None, "session": None, "ended": None,
           "chain": chain_public()}
    if r is None and _A.ended:      # why the admin login ended on its own ("idle"): reported once
        out["ended"], _A.ended = _A.ended, None
    if r == "session":
        pid = session_id()
        try:
            label = next((w["label"] for w in _payments()._wallets() if w["id"] == pid), pid)
        except at_rest.Integrity:   # the status must still load
            label = pid
        out["session"] = {"id": pid, "label": label}
    return out


def op_status(params: dict, event) -> dict:
    return status()


def chain_public() -> dict:
    """What the app shows and offers on this process's chain (auth.status "chain"): its name and native asset, the
    wallet app the owner signs in, an address's length, what the agent may do here, and the RPC a login is checked
    through."""
    from . import auth_starknet
    from starknet_wallet.policy import KNOWN_CHAINS
    c = _chain.active()
    return {"key": c.key, "name": c.name, "short_name": c.short_name, "network_id": KNOWN_CHAINS[c.key],
            "native": c.native_symbol, "owner_wallet": c.owner_wallet, "contract": c.wallet_contract,
            "address_chars": 2 + c.hex_digits,
            "capabilities": sorted(c.capabilities),
            "login_rpc": auth_starknet.login_rpc_view()}


# ---------------------------------------------------------------- the admin's address book

def _book_out() -> dict:
    from agent import wallet_stub
    path = wallet_stub.book_path(admin_folder())
    out = {"contacts": [], "own": path != wallet_stub.ADDRESS_BOOK_PATH, "max": wallet_stub.MAX_CONTACTS,
           "error": None, "editable": True}
    try:
        from .payments import _checksum
        book = wallet_stub.load_address_book(path)
        out["contacts"] = [{"name": n, "address": _checksum(a)} for n, a in sorted(book.items(), key=lambda x: x[0].lower())]
    except Exception as e:   # noqa: BLE001 - shown in the panel
        out["error"] = f"address book unreadable: {type(e).__name__}: {e}"
    return out


def admin_book() -> dict:
    """The admin's address book (names for the allowlist chips and the Admin recipients list)."""
    from agent import wallet_stub
    return wallet_stub.load_address_book(wallet_stub.book_path(admin_folder()))


def _edit(fn) -> dict:
    from agent import wallet_stub
    with _A.lock:
        try:
            admin_folder().mkdir(parents=True, exist_ok=True)
            fn(wallet_stub, admin_folder())
        except (ValueError, OSError) as e:
            raise EngineError("refused", str(e)) from None
    return {"book": _book_out()}


def op_book(params: dict, event) -> dict:
    return {"book": _book_out()}


def op_book_add(params: dict, event) -> dict:
    name = _str(params, "name", max_len=100)
    address = _str(params, "address", max_len=100)
    return _edit(lambda ws, folder: ws.add_contact(folder, name, address))


def op_book_remove(params: dict, event) -> dict:
    name = _str(params, "name", max_len=100)
    return _edit(lambda ws, folder: ws.remove_contact(folder, name))


OPS = {
    "auth.status": op_status,
    "auth.admin.begin": op_admin_begin,
    "auth.admin.wait": op_admin_wait,
    "auth.admin.open": op_admin_open,
    "auth.admin.cancel": op_admin_cancel,
    "auth.logout": op_logout,
    "admin.book": op_book,
    "admin.book.add": op_book_add,
    "admin.book.remove": op_book_remove,
}
