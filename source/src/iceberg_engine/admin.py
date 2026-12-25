"""Admin panel ops: several IcebergAccount wallets, one active (policy_wallet/profiles.py, starknet_wallet/profiles.py),
their signer policy, and the OWNER's actions, which the owner's own Starknet wallet (Argent X, Braavos) signs on the
owner page (owner_bridge.py).

The Starknet ops (RPC, list, create, status, wallet.use, chain.begin / wait / details / verify) are in
admin_starknet.py. This module holds what does not depend on the chain: the wallet files and the local freeze switch,
the session address book, and opening or cancelling an owner action that is waiting on the owner page.

    admin.activate / archive / delete {id}
    admin.freeze / unfreeze {id}   the off-chain PAUSED switch (the signer refuses to sign while it exists)
    admin.session_book.add|remove  the names a session wallet's agent may pay
    admin.chain.open / cancel {token}

Each admin account sees and acts on its own wallets only (profiles.belongs_to: the recorded on-chain owner, or
before the deploy the admin account that created it), and only its own owner actions. Every op that takes a wallet
id or an action token checks this (_mine, _my_action); another account's wallet answers "No such wallet." Only the
owner account can change the account's limits, recipients, guardian or pause. The engine never holds that key; it
only builds the calls and checks the result through its own RPC.
"""

import json

import at_rest
import webbrowser

from . import EngineError
from .owner_bridge import BRIDGE, FINAL


def _pw():
    """The wallet-file packages. Say so plainly when one is missing."""
    try:
        from policy_wallet import config, profiles, signer_policy
    except ModuleNotFoundError as e:
        raise EngineError("missing_packages", f"Wallet support needs `{e.name}`. Install the pinned packages: "
                          "pip install -r requirements.txt") from None
    return config, profiles, signer_policy


def _call(fn, *args):
    _, profiles, signer_policy = _pw()
    try:
        return fn(*args)
    except (profiles.ProfileError, signer_policy.PolicyFileError) as e:
        raise EngineError("refused", str(e)) from None


def _str(params, key, limit=200) -> str:
    v = params.get(key, "")
    if not isinstance(v, str) or len(v) > limit:
        raise EngineError("bad_request", f"{key} must be a string of at most {limit} characters")
    return v.strip()


def _id(params) -> str:
    return _str(params, "id", 40)


def _admin() -> str:
    """The logged-in admin account (checksummed). auth.check lets admin.* ops through only for the admin."""
    from . import auth
    if auth.role() != "admin" or not auth._A.admin:
        raise EngineError("login_required", "Log in as the admin first.")
    return auth._A.admin


def _mine(pid: str) -> dict:
    """describe() of a wallet of the logged-in admin. Another account's wallet answers exactly like a missing one,
    so its existence is not revealed."""
    _, profiles, _ = _pw()
    info = _call(profiles.describe, pid)
    if not profiles.belongs_to(info, _admin()):
        raise EngineError("refused", "No such wallet.")
    return info


def _my_action(token: str):
    """An owner action started by the logged-in admin, or None (gone, a login, or another account's)."""
    a = BRIDGE.get(token)
    if a is None or a.meta.get("action") == "login" or str(a.meta.get("admin") or "").lower() != _admin().lower():
        return None
    return a


def _address_book(pid: str | None = None) -> tuple[list[dict], str | None]:
    """Names for addresses, as [{name, address}] sorted by name, or the reason they could not be read. Local file
    only, no RPC. The admin's own book when the admin is logged in; a session's own book for its own wallet
    (pw.chain.details). `pid` is the wallet being shown; names never decide who can be paid."""
    try:
        from agent import wallet_stub
        from . import auth
        if auth.role() == "session":
            from policy_wallet import profiles
            book = wallet_stub.load_address_book(wallet_stub.book_path(profiles.folder(auth.session_id())))
        else:
            book = auth.admin_book()
    except Exception as e:   # noqa: BLE001 - shown in the panel; the wallet's own state is still returned
        return [], f"address book unreadable: {type(e).__name__}: {e}"
    return [{"name": n, "address": str(a)} for n, a in sorted(book.items(), key=lambda x: x[0].lower())], None


def _session_book(pid: str) -> dict:
    """A session wallet's own address book (the names its agent may pay, and the contacts an extracted recipient
    must match). Local file only."""
    from agent import wallet_stub
    _, profiles, _ = _pw()
    path = wallet_stub.book_path(profiles.folder(pid))
    out = {"contacts": [], "own": path != wallet_stub.ADDRESS_BOOK_PATH, "max": wallet_stub.MAX_CONTACTS, "error": None}
    try:
        book = wallet_stub.load_address_book(path)
        out["contacts"] = [{"name": n, "address": str(a)} for n, a in sorted(book.items(), key=lambda x: x[0].lower())]
    except Exception as e:   # noqa: BLE001 - shown in the panel
        out["error"] = f"address book unreadable: {type(e).__name__}: {e}"
    return out


def _edit_session_book(params: dict, edit) -> dict:
    from agent import wallet_stub
    _, profiles, _ = _pw()
    pid = _mine(_id(params))["id"]
    try:
        edit(wallet_stub, profiles.folder(pid))
    except (ValueError, OSError) as e:
        raise EngineError("refused", str(e)) from None
    return {"session_book": _session_book(pid)}


def op_session_book_add(params: dict, event) -> dict:
    name, address = _str(params, "name", 100), _str(params, "address", 100)
    return _edit_session_book(params, lambda ws, folder: ws.add_contact(folder, name, address))


def op_session_book_remove(params: dict, event) -> dict:
    name = _str(params, "name", 100)
    return _edit_session_book(params, lambda ws, folder: ws.remove_contact(folder, name))


def _payments():
    from . import payments
    return payments


def op_activate(params: dict, event) -> dict:
    _, profiles, _ = _pw()
    pid = _id(params)
    _mine(pid)
    _payments().on_profile_change()   # before the switch: an open payment is cancelled in the old wallet's audit
    _call(profiles.set_active, pid)
    return {"ok": True}


def op_archive(params: dict, event) -> dict:
    _, profiles, _ = _pw()
    pid = _id(params)
    _mine(pid)
    if pid == _pw()[0].active_profile():
        _payments().on_profile_change()
    _call(profiles.archive, pid)
    return {"ok": True}


def _delete_wallet_runs(pid: str, wallet: str | None) -> None:
    """Remove all run records in `runs/` belonging to wallet `pid` or its contract address."""
    try:
        from agent import runlog
    except ImportError:
        return
    if not runlog.RUNS_DIR.is_dir():
        return
    w_low = str(wallet or "").lower()
    for path in runlog.RUNS_DIR.glob("*.json"):
        try:
            rec = json.loads(at_rest.read_text(path))   # Locked (another account's run) is an OSError: skipped
        except (OSError, ValueError):
            continue
        if not isinstance(rec, dict):
            continue
        tag = rec.get("session")
        pw = rec.get("policy_wallet")
        hit = (
            isinstance(tag, dict) and (tag.get("id") == pid or (w_low and str(tag.get("wallet") or "").lower() == w_low))
        ) or (
            bool(w_low) and isinstance(pw, dict) and str(pw.get("wallet") or "").lower() == w_low
        )
        if hit:
            try:
                runlog.trace_path(path.stem).unlink(missing_ok=True)   # its diagnostic trace, if traces were on
                path.unlink(missing_ok=True)
            except OSError:
                pass


def op_delete(params: dict, event) -> dict:
    config, profiles, _ = _pw()
    pid = _id(params)
    info = _mine(pid)
    for a in BRIDGE.open_actions():
        if a.meta.get("id") == pid:
            BRIDGE.cancel(a.token)
    pay = _payments()
    if pid == config.active_profile() or pay._P.login == pid:
        pay.on_profile_change()
    pay._P.login_fails.pop(pid, None)
    pay._invalidate()
    try:
        from . import conversation
        conversation._C.conv = None
    except Exception:   # noqa: BLE001
        pass
    _delete_wallet_runs(pid, info.get("wallet"))
    _call(profiles.delete, pid)
    return {"ok": True}


def op_freeze(params: dict, event) -> dict:
    _, profiles, _ = _pw()
    _call(profiles.freeze, _mine(_id(params))["id"])
    _payments()._invalidate()   # status() reports the local freeze
    return {"ok": True}


def op_unfreeze(params: dict, event) -> dict:
    _, profiles, _ = _pw()
    _call(profiles.unfreeze_local, _mine(_id(params))["id"])
    _payments()._invalidate()   # status() reports the local freeze
    return {"ok": True, "note": "Local switch cleared. If the wallet is paused on-chain, the owner must also unpause it."}


def _open(url: str) -> bool:
    try:
        return bool(webbrowser.open(url, new=2))
    except webbrowser.Error:
        return False


def op_chain_open(params: dict, event) -> dict:
    a = _my_action(_str(params, "token", 64))
    if a is None or a.state in FINAL:
        raise EngineError("refused", "That owner action is finished. Start it again.")
    return {"opened": _open(BRIDGE.url(a.token))}


def op_chain_cancel(params: dict, event) -> dict:
    a = _my_action(_str(params, "token", 64))
    if a is not None:
        BRIDGE.cancel(a.token)
    return {"ok": True}


def _shared_ops() -> dict:
    return {
        "admin.activate": op_activate,
        "admin.archive": op_archive,
        "admin.delete": op_delete,
        "admin.freeze": op_freeze,
        "admin.unfreeze": op_unfreeze,
        "admin.session_book.add": op_session_book_add,
        "admin.session_book.remove": op_session_book_remove,
        "admin.chain.open": op_chain_open,
        "admin.chain.cancel": op_chain_cancel,
    }


def _ops() -> dict:
    from . import admin_starknet
    return {**_shared_ops(), **admin_starknet.ops()}


OPS = _ops()
