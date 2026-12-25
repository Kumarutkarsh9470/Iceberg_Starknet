"""IcebergAccount payments for the native UI.

Logging in to a session (Login page) turns payments on: `execute()` builds the graph with the active profile's
StarknetSessionSigner and an in-memory
checkpointer. A prepared transaction pauses the graph at `approve` (interrupt #1). The paused graph is kept here as
the one open *flow*, outside the run lock, so other ops keep working while the human reads the preview.

    pw.approve  resume `approve` with {decision, digest, acknowledged}; the graph pauses at `pw_sign` (interrupt #2);
                the password goes straight to SessionSigner.approve_and_send() and is dropped; resume `pw_sign`
                with the constant "done" (it reads the public outcome back from the signer). The signer waits a
                bounded time for the receipt: "sent" = mined, "failed" = reverted on-chain, "pending" = broadcast,
                not mined yet. A pending or unknown outcome is settled on later pw.status reads (_settle).
    pw.retry    after a wrong password: sign again
    pw.decline  before signing: resume with "reject"; after a wrong password: cancel in the signer, resume "done"
    pw.login    {name, password}: pick a wallet by its name, check its session-key password (decrypt, then drop the key),
                make it the active wallet and pay through it. Every payment still needs the password again.
    pw.logout   stop paying through the wallet (an open payment is cancelled)
    pw.book.add {name, address} / pw.book.remove {name}: edit the active wallet's own address book
                (<profile folder>/contacts.json; local file, no RPC, no login needed: like the file itself)

The password is never stored, logged, put in graph state, the resume value, the run record or an event. The
request log the frontend keeps shows `"password": "<hidden>"` (see view::trace)."""

# TUNABLE PARAMETERS
MAX_PASSWORD_CHARS = 1024      # longer input is refused before it reaches the KDF
MAX_ACKS = 16                  # acknowledged risk codes accepted from the UI
MAX_NAME_CHARS = 60            # wallet name typed at login
MAX_CONTACT_INPUT_CHARS = 100  # a contact name or address typed in the Wallet tab
LOGIN_FAILS_BEFORE_LOCK = 5    # wrong login passwords in a row (per wallet) before login is locked ...
LOGIN_LOCK_S = 15 * 60         # ... for this long
STATUS_CACHE_S = 15            # a wallet read (1-2 RPC requests) is reused this long; public RPCs rate-limit
                               # (also the least time between two checks of unconfirmed payments, see _settle)
LATE_RECEIPTS_PER_READ = 3     # payments an earlier run of the app left "pending": receipts read per status read

import os
import threading
import time
from uuid import uuid4

import at_rest
from core import chain

from . import EngineError, _S, _str, log_exception, scrub

_FLOW_ID_CHARS = 32


class _State:
    def __init__(self):
        self.lock = threading.RLock()
        self.use = False              # logged in: run() and conversation runs go through the signer
        self.login: str | None = None  # profile id logged in to (always the active one while `use`)
        self.login_fails: dict[str, tuple[int, float]] = {}   # profile id -> (wrong in a row, locked until)
        self.signer = None
        self.signer_key = None        # (profile id, wallet folder, rpc url) the cached signer was built for
        self.flow: dict | None = None
        self.files = None             # (policy, wallet) file stamps the cached signer last loaded
        self.status = None            # (monotonic time, op_status result) for STATUS_CACHE_S
        self.tokens = None            # (monotonic time, signer.token_status()) for STATUS_CACHE_S
        self.settled = 0.0            # monotonic time of the last _settle() that asked the chain
        self.waiting: list = []       # (pendingId, kind, tx hash) the audit log still shows as "pending"


_P = _State()


def _pw():
    try:
        from policy_wallet import config
        from policy_wallet.rpc import RpcError
        from policy_wallet.signer import SignerError
        from starknet_wallet.agent import StarknetWalletAccount
        from starknet_wallet.rpc import StarknetRpc
        from starknet_wallet.signer import StarknetSessionSigner
    except ImportError as e:
        raise EngineError("missing_packages", f"The wallet needs packages that are not installed: {e.name}. "
                                              "Run `pip install -r requirements.txt`.") from None
    return config, StarknetWalletAccount, StarknetRpc, RpcError, StarknetSessionSigner, SignerError


def _key():
    """What the cached signer was built from: profile, folder, RPC and session key. The policy and the wallet
    address are not part of it: admin edits to those are re-read in place (_reload_files), which keeps a waiting
    payment and the wrong-password lockout. A new signer would reset both."""
    config = _pw()[0]
    paths = config.Paths

    def stamp(path):
        try:
            return path.stat().st_mtime_ns
        except OSError:
            return None
    return (config.active_profile(), str(config.home()), _rpc_url(config), stamp(paths.keystore))


def _rpc_url(config) -> str:
    """The saved RPC choice, else POLICY_WALLET_RPC_URL. No public endpoint is a default: a wallet needs one of them."""
    return config.saved_rpc_url() or os.environ.get("POLICY_WALLET_RPC_URL", "")


def _file_stamps():
    paths = _pw()[0].Paths

    def stamp(path):
        try:
            st = path.stat()
            return st.st_mtime_ns, st.st_size
        except OSError:
            return None
    return stamp(paths.policy), stamp(paths.wallet)


def _reload_files(signer) -> None:
    """Re-read signer_policy.json and wallet.json into the cached signer when the admin page changed them.

    A limit edit or a different contract address cancels the waiting payment (it was prepared and shown under the old
    policy) but keeps the lockout. An unreadable policy file refuses
    to go on rather than keep signing with the old limits."""
    import json

    from policy_wallet.signer_policy import PolicyFileError
    from starknet_wallet.policy import StarknetSignerPolicy
    policy_class, canonical = StarknetSignerPolicy, chain.canonical_address

    now = _file_stamps()
    if now == _P.files:
        return
    paths = _pw()[0].Paths
    try:
        policy = policy_class.load(paths.policy)
    except (PolicyFileError, OSError, ValueError) as e:
        raise EngineError("not_ready", f"Wallet not ready: the signer policy cannot be read: {e}") from None
    try:
        wallet = canonical(json.loads(at_rest.read_text(paths.wallet))["address"])
    except (OSError, ValueError, KeyError, TypeError):
        wallet = None             # keep the last good address; status() then reports the problem
    if wallet is not None and signer.wallet is not None and wallet.lower() != str(signer.wallet).lower():
        _drop_flow("the wallet's contract address changed")
    elif policy != signer.policy:
        # A payment is approved under the policy it was prepared under (signer.policy_version): a limit edit
        # ends the waiting one now, rather than at the password.
        _drop_flow("the wallet's limits changed")
    with signer.lock:
        signer.policy = policy
        if wallet is not None:
            signer.wallet = wallet
    _P.files = now
    _P.status = None


def _signer():
    """The SessionSigner for the active wallet, cached while `_key()` is unchanged. Its audit, spend and freeze
    files follow the *active* profile, so an open payment of another wallet is dropped without touching it;
    nothing holds that signer any more, so its payment can never be signed."""
    _, _, Rpc, RpcError, SessionSigner, SignerError = _pw()
    key = _key()
    with _P.lock:
        if _P.signer is not None and _P.signer_key == key:
            _reload_files(_P.signer)
            return _P.signer
        if _P.signer_key is not None and _P.signer_key[1] == key[1]:
            _drop_flow("the wallet settings changed")    # same folder: the cancellation is audited correctly
        _forget("the active wallet changed")
        _P.signer, _P.signer_key = None, None
        if not key[2]:
            raise EngineError("not_ready", f"Wallet not ready: set an RPC URL for {chain.active().name} "
                                           "(POLICY_WALLET_RPC_URL, or the RPC setting in Admin).")
        try:
            signer = SessionSigner(Rpc(key[2], wallet=key[0]))
        except (SignerError, RpcError, OSError, ValueError) as e:
            raise EngineError("not_ready", f"Wallet not ready: {e}") from None
        _P.signer, _P.signer_key = signer, key
        _P.files = _file_stamps()
        _P.status = None
        return signer


def _wallet_status(force: bool = False) -> dict:
    """signer.status(), cached for STATUS_CACHE_S. Raises like _signer() / signer.status()."""
    now = time.monotonic()
    signer = _signer()
    if not force and _P.status is not None and now - _P.status[0] < STATUS_CACHE_S:
        return _P.status[1]
    s = signer.status()
    _P.status = (now, s)
    return s


def _token_status(force: bool = False) -> dict:
    """signer.token_status() (token balances and limits), cached like _wallet_status.
    Read only for the Wallet tab, not on every payment step."""
    now = time.monotonic()
    if not force and _P.tokens is not None and now - _P.tokens[0] < STATUS_CACHE_S:
        return _P.tokens[1]
    t = _signer().token_status()
    _P.tokens = (now, t)
    return t


def _invalidate() -> None:
    """Forget the cached status: login / logout, a finished payment, a wrong password, a freeze, an admin change."""
    _P.status = None
    _P.tokens = None


def enabled() -> bool:
    return _P.use


# ---------------------------------------------------------------- used by execute()

def build(planner, connector, gmail_client=False):
    """Graph, config and signer for one wallet run. Replaces any open flow (its payment is cancelled)."""
    from agent import graph
    _, WalletAccount, _, RpcError, _, _ = _pw()
    signer = _signer()
    _drop_flow("a new request replaced it")
    try:
        s = _wallet_status()      # reuse a fresh read: each one is 1-2 RPC requests (the signer re-checks before signing)
    except (RpcError, OSError, ValueError) as e:
        raise EngineError("not_ready", f"Wallet not ready: {e}. Try another POLICY_WALLET_RPC_URL.") from None
    base = WalletAccount.from_status(signer, s)   # as connect(), no second read
    # Signing-time checks and the policy version use the engine's live rules (rebuilt when the address book
    # changes), not only this run's snapshot: a rule or contact change after the preview refuses the approval.
    from . import _security_module
    signer.rules_module = _security_module
    compiled = graph.build_graph(planner=planner, wallet_factory=base.fresh, connector=connector, policy_wallet=signer,
                                   gmail_client=gmail_client)
    return compiled, {"configurable": {"thread_id": uuid4().hex}}


def hold(compiled, config, preview: dict, run_id: str, save=None, requests: list | None = None) -> dict:
    """Keep the graph paused at `approve`. `save(result, egress) -> path` writes the run record with the payment's
    outcome and the requests it made; it is called exactly once, when the flow ends (finished or dropped).
    `requests`: what the run recorded so far (policy_wallet.rpc.record_requests); signing adds to it. Returns what
    the UI draws."""
    from . import disclosure
    r = disclosure.route(force=True)
    told = disclosure.payment(preview, r)   # read now, before the user decides
    with _P.lock:
        _P.flow = {"id": uuid4().hex, "graph": compiled, "config": config, "preview": preview, "key": _P.signer_key,
                   "stage": "preview", "sign": None, "error": None, "result": None, "run_id": run_id, "save": save,
                   "disclosure": told, "disclosure_after": None, "route": r, "requests": list(requests or [])}
        return _public(_P.flow)


def _requests(flow: dict) -> list[dict]:
    from . import disclosure
    return disclosure.requests(flow.get("requests"), flow.get("route"))


def _forget(reason: str) -> None:
    """Clear the open flow without touching a signer (it belongs to another wallet now); save its record."""
    flow, _P.flow = _P.flow, None
    if flow is not None and flow["result"] is None:
        _save(flow, {"status": "declined", "reason": reason})


def _save(flow: dict, result: dict) -> None:
    """Write the paused run's record once, with the outcome. A failure to write is logged, never raised: the
    payment's result (possibly already on-chain) must still reach the UI."""
    save, flow["save"] = flow.get("save"), None
    if save is None:
        return
    try:
        flow["path"] = save(result, {"disclosure": flow.get("disclosure_after") or flow.get("disclosure"),
                                     "requests": _requests(flow)})
    except Exception as e:  # noqa: BLE001
        import sys
        print(f"[engine] could not save run record {flow.get('run_id')}: {type(e).__name__}: {e}", file=sys.stderr)


def drop_on_plain_run() -> None:
    """A run without the wallet replaces the approval panel."""
    _drop_flow("a new request replaced it")


def _drop_flow(reason: str) -> None:
    with _P.lock:
        flow, _P.flow = _P.flow, None
        if flow is None or flow["result"] is not None:
            return
        if _P.signer is None or flow["key"] != _P.signer_key:
            _save(flow, {"status": "declined", "reason": reason})   # that signer is gone: nothing can sign it
            return
        pid = (flow["sign"] or {}).get("pendingId") or flow["preview"]["payload"].get("pendingId")
        if pid:
            _P.signer.cancel(pid, reason)
        _save(flow, {"status": "declined", "reason": reason})


def _public(flow: dict | None) -> dict | None:
    if flow is None:
        return None
    p = flow["preview"]
    return {"id": flow["id"], "stage": flow["stage"], "error": flow["error"], "result": flow["result"],
            "run_id": flow["run_id"], "saved": bool(flow.get("path")),
            "disclosure": flow.get("disclosure"), "disclosure_after": flow.get("disclosure_after"),
            "requests": _requests(flow),
            "preview": {k: p.get(k) for k in ("action", "kind", "summary", "payload", "grounding", "risk_flags", "injection_flags",
                                              "input_warnings", "required_acks", "digest", "expires_at")}}


# ---------------------------------------------------------------- ops

def _flow(params: dict, *stages: str) -> dict:
    fid = _str(params, "flow", max_len=_FLOW_ID_CHARS)
    flow = _P.flow
    if flow is None or flow["id"] != fid:
        raise EngineError("stale", "This payment is no longer waiting for approval.")
    if flow["stage"] not in stages:
        raise EngineError("stale", f"This payment is {flow['stage']}, not waiting for that step.")
    if flow["key"] != _key():
        _forget("the active wallet changed")
        raise EngineError("stale", "The active wallet changed. Nothing was signed; run the request again.")
    return flow


def _password(params: dict) -> str:
    pw = params.get("password")
    if not isinstance(pw, str) or not pw:
        raise EngineError("bad_request", "Type the session-key password, or Decline.")
    if len(pw) > MAX_PASSWORD_CHARS:
        raise EngineError("bad_request", "password too long")
    return pw


def _with_run_lock(fn):
    """Resuming the graph touches the security module (ledger); never alongside a pipeline run."""
    def op(params: dict, event) -> dict:
        if not _S.run_lock.acquire(blocking=False):
            raise EngineError("busy", "another request is still running")
        try:
            with _P.lock:
                return fn(params, event)
        finally:
            _S.run_lock.release()
    return op


def _resume(flow: dict, value) -> dict:
    from langgraph.types import Command
    from policy_wallet.rpc import record_requests
    with record_requests(flow["requests"]):   # the checks after approval and the receipt reads
        return flow["graph"].invoke(Command(resume=value), flow["config"])


def _finish(flow: dict, state: dict) -> dict:
    flow["stage"], flow["error"] = "done", None
    flow["result"] = state.get("pw_result") or {"status": "declined", "reason": "not approved"}
    flow["graph"] = None   # the checkpointer goes with it
    if flow["result"].get("tx_hash") or flow["result"].get("tx_hashes"):   # something was broadcast: the route as it was then
        from . import disclosure
        flow["route"] = disclosure.route(force=True)
        flow["disclosure_after"] = disclosure.payment(flow["preview"], flow["route"])
    _save(flow, flow["result"])
    _invalidate()          # balance / limits / lockout changed
    return {"flow": _public(flow)}


def _sign(flow: dict, password: str) -> dict:
    signer = _P.signer
    pid = flow["sign"]["pendingId"]
    from policy_wallet.rpc import record_requests
    try:
        with record_requests(flow["requests"]):   # nonce, gas, the broadcast, the receipt
            result = signer.approve_and_send(pid, flow["sign"]["digest"], password)
    except Exception:   # noqa: BLE001 - never leave the flow stuck in "resuming" with the payment still open
        password = None  # noqa: F841
        log_exception()
        signer.cancel(pid, "signing failed unexpectedly")      # no-op if the signer already recorded an outcome
        return _finish(flow, {"pw_result": signer.outcome(pid)})
    password = None  # noqa: F841 - drop the reference before anything else runs
    if result.status in ("bad_password", "locked", "retry"):    # the payment is still open: stay on the sign step
        _invalidate()      # `locked` is part of the status
        flow["stage"], flow["error"] = "sign", result.reason
        return {"flow": _public(flow)}
    try:
        state = _resume(flow, "done")
    except Exception:   # noqa: BLE001 - the signer's outcome (maybe "sent") must still reach the user
        log_exception()
        state = {"pw_result": signer.outcome(pid)}
    return _finish(flow, state)


@_with_run_lock
def op_approve(params: dict, event) -> dict:
    flow = _flow(params, "preview")
    password = _password(params)
    acks = params.get("acknowledged", [])
    if not isinstance(acks, list) or len(acks) > MAX_ACKS or not all(isinstance(a, str) for a in acks):
        raise EngineError("bad_request", "acknowledged must be a list of strings")
    if set(acks) != set(flow["preview"]["required_acks"]):
        raise EngineError("bad_request", "Acknowledge each warning before approving.")
    digest = _str(params, "digest", max_len=200)
    flow["stage"] = "resuming"    # consumed: a second click cannot resume twice
    state = _resume(flow, {"decision": "approve", "digest": digest, "acknowledged": acks})
    interrupts = state.get("__interrupt__")
    if not interrupts:            # the graph refused (expired / changed / missing acks)
        return _finish(flow, state)
    flow["sign"] = interrupts[0].value   # {"pendingId", "digest"}: public
    return _sign(flow, password)


@_with_run_lock
def op_retry(params: dict, event) -> dict:
    flow = _flow(params, "sign")
    return _sign(flow, _password(params))


@_with_run_lock
def op_decline(params: dict, event) -> dict:
    flow = _flow(params, "preview", "sign")
    if flow["stage"] == "sign":
        _P.signer.cancel(flow["sign"]["pendingId"])
        return _finish(flow, _resume(flow, "done"))
    flow["stage"] = "resuming"
    return _finish(flow, _resume(flow, {"decision": "reject", "digest": flow["preview"]["digest"], "acknowledged": []}))


def op_dismiss(params: dict, event) -> dict:
    with _P.lock:
        if _P.flow is not None and _P.flow["result"] is not None:
            _P.flow = None
    return {"flow": _public(_P.flow)}


def op_status(params: dict, event) -> dict:
    """Readiness of the active wallet (one RPC batch). Never fails: problems come back as `reason`."""
    config, _, _, RpcError, _, _ = _pw()
    active = config.active_profile()
    with _P.lock:
        if _P.use and _P.login != active:      # the active wallet changed outside this app (another copy of the app, the CLI)
            _logout("the active wallet changed")
    out = {"use": _P.use, "profile": active, "ready": False, "reason": None, "wallet": None,
           "frozen_local": config.Paths.paused.exists(), "wallets": _wallets(), "login": None,
           "book": _book(config)}
    if not _P.use:   # logged out: no RPC traffic
        out["flow"] = None
        return out
    out["payments"] = _local_payments(config, out["book"])   # the signer's own log: local file, no RPC
    if _settle(force=bool(params.get("refresh"))):           # unconfirmed payments: ask the chain (one request)
        out["payments"] = _local_payments(config, out["book"])
    out["login"] = next(({"id": w["id"], "label": w["label"]} for w in out["wallets"] if w["id"] == _P.login), None)
    from . import admin_starknet
    out["rpc_host"] = admin_starknet._rpc_view()["host"]   # the host only: a URL's path can hold an API key
    from . import disclosure
    out["egress"] = disclosure.reads(disclosure.route(force=bool(params.get("refresh"))))   # who sees these reads
    try:
        out["wallet"] = _wallet_status(force=bool(params.get("refresh")))
        out["ready"] = True
    except EngineError as e:
        out["reason"] = str(e)
    except (RpcError, OSError, ValueError) as e:
        out["reason"] = scrub(f"{type(e).__name__}: {e}")   # an RPC error can quote the URL, API key included
    if out["ready"]:
        try:
            out["assets"] = _token_status(force=bool(params.get("refresh")))
        except (EngineError, RpcError, OSError, ValueError) as e:
            out["assets"] = {"token_support": None, "tokens": [], "swaps": None, "error": scrub(f"{type(e).__name__}: {e}")}
    with _P.lock:
        if _P.flow is not None and _P.flow["key"] != _key():
            _forget("the active wallet changed")
        out["flow"] = _public(_P.flow)
    return out


def _book(config) -> dict:
    """The active wallet's address book (local file): what the agent resolves names from."""
    from agent import wallet_stub
    path = wallet_stub.book_path()
    out = {"contacts": [], "own": path != wallet_stub.ADDRESS_BOOK_PATH, "max": wallet_stub.MAX_CONTACTS,
           "error": None, "editable": config.active_profile() is not None}
    try:
        book = wallet_stub.load_address_book(path)
        out["contacts"] = [{"name": n, "address": str(a)} for n, a in sorted(book.items(), key=lambda x: x[0].lower())]
    except Exception as e:   # noqa: BLE001 - shown in the Wallet tab
        out["error"] = f"address book unreadable: {type(e).__name__}: {e}"
    return out


def _edit_book(edit) -> dict:
    from agent import wallet_stub
    from policy_wallet import config, profiles
    pid = config.active_profile()
    if pid is None:
        raise EngineError("refused", "No active wallet. Create one in Admin first.")
    with _P.lock:
        try:
            edit(wallet_stub, profiles.folder(pid))
        except (ValueError, OSError) as e:
            raise EngineError("refused", str(e)) from None
    return {"book": _book(config)}   # the book only: an edit must not cause a wallet read through the RPC


def _names(book: dict) -> dict[str, str]:
    return {c["address"].lower(): c["name"] for c in book.get("contacts", [])}


_ROW_STATES = {"confirmed": "confirmed", "failed": "failed", "dropped": "failed", "pending": "pending"}


def _receipt_states(audit_path) -> tuple[dict, list]:
    """What the signer logged about each broadcast after the RPC accepted it (signer._set): {tx hash, lowercase:
    "confirmed" | "failed" | "pending"}, the last line winning ("dropped", never mined, shows as failed), and the
    ones still pending as (pendingId, kind, tx hash), newest first. Local file, no RPC."""
    import json

    from policy_wallet.history import _lines
    states, who = {}, {}
    for line in _lines(audit_path):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        state, tx = (_ROW_STATES.get(e.get("event")), e.get("sentTx")) if isinstance(e, dict) else (None, None)
        if state and isinstance(tx, str):
            states.pop(tx.lower(), None)     # keeps the dict in the order of each transaction's last line
            states[tx.lower()] = state
            who[tx.lower()] = (e.get("pendingId"), e.get("kind"), tx)
    return states, [who[t] for t, s in reversed(states.items()) if s == "pending"]


def _local_payments(config, book: dict) -> list[dict]:
    """The signer's log as rows. A row is "sent" (broadcast) unless the signer logged what the chain did with it:
    "confirmed", "failed" (reverted, or never mined) or "pending" (no receipt yet)."""
    from . import payment_log
    try:
        rows = payment_log.local(config.Paths.audit, _names(book))
        states, _P.waiting = _receipt_states(config.Paths.audit)
        for row in rows:
            row["status"] = states.get(str(row["tx"]).lower(), row["status"])
        return rows
    except Exception:   # noqa: BLE001 - an unreadable log shows as no payments, never breaks the Wallet tab
        log_exception()
        return []


def _settle(force: bool = False) -> bool:
    """Ask the chain about payments whose outcome is still open and take over what it shows: the signer's own
    pending / unknown broadcasts (signer.reconcile: one RPC request, which also corrects the daily spend and the
    Cedar ledgers) and up to LATE_RECEIPTS_PER_READ payments an earlier run of the app left "pending" in the log.
    The open payment card gets the new outcome. True when something changed.

    No RPC request while nothing is open, and at most one round every STATUS_CACHE_S unless `force`. Skipped
    while a request runs: its own prepare step reconciles, and the ledgers are not written from two threads."""
    signer = _P.signer
    if signer is None or not _P.use:
        return False
    late = [w for w in _P.waiting if isinstance(w[0], str) and signer.outcome(w[0]) is None][:LATE_RECEIPTS_PER_READ]
    if not (signer.unsettled() or late):
        return False
    now = time.monotonic()
    if not force and now - _P.settled < STATUS_CACHE_S:
        return False
    if not _S.run_lock.acquire(blocking=False):
        return False
    try:
        with _P.lock:
            _P.settled = now
            changed = bool(signer.reconcile())
            RpcError = _pw()[3]
            for pid, kind, tx in late:
                try:
                    changed = signer.settle_logged(pid, kind, tx) is not None or changed
                except (RpcError, OSError):
                    break               # the RPC is not answering: the rest wait for the next read
            flow = _P.flow
            if (changed and flow is not None and isinstance(flow.get("result"), dict) and flow.get("sign")
                    and flow["key"] == _P.signer_key and flow["result"].get("status") in ("pending", "unknown", "dropped", "partial")):
                fresh = signer.outcome(flow["sign"]["pendingId"])
                if fresh is not None:
                    flow["result"] = fresh      # the run record was written once, with the outcome known then
            if changed:
                _invalidate()                   # balance and limits moved
            return changed
    except Exception:   # noqa: BLE001 - a status read must not fail because a receipt could not be settled
        log_exception()
        return False
    finally:
        _S.run_lock.release()


def op_payments_chain(params: dict, event) -> dict:
    """pw.payments.chain: the account's outgoing token transfers read from the chain, merged with the local log
    (starknet_views.history)."""
    from policy_wallet import profiles
    from . import starknet_views
    config = _pw()[0]
    if not _P.use or not _P.login:
        raise EngineError("login_required", "Log in to a session first.")
    try:
        wallet = profiles.describe(_P.login).get("wallet")
    except profiles.ProfileError as e:
        raise EngineError("refused", str(e)) from None
    if not wallet:
        raise EngineError("refused", "This wallet has no account yet.")
    book = _book(config)
    return starknet_views.history(_P.login, wallet, _local_payments(config, book), _names(book))


def op_chain_details(params: dict, event) -> dict:
    """The logged-in session's on-chain rules (limits, allowlist, owner): admin.chain.details for its own wallet."""
    from . import admin_starknet
    if not _P.use or not _P.login:
        raise EngineError("login_required", "Log in to a session first.")
    return admin_starknet.chain_details(_P.login)


def op_book_add(params: dict, event) -> dict:
    name = _str(params, "name", max_len=MAX_CONTACT_INPUT_CHARS)
    address = _str(params, "address", max_len=MAX_CONTACT_INPUT_CHARS)
    return _edit_book(lambda ws, folder: ws.add_contact(folder, name, address))


def op_book_remove(params: dict, event) -> dict:
    name = _str(params, "name", max_len=MAX_CONTACT_INPUT_CHARS)
    return _edit_book(lambda ws, folder: ws.remove_contact(folder, name))


def _wallets() -> list[dict]:
    """Wallets a user can log in to: local files only (names, no RPC). Scoped to the logged-in admin when set."""
    try:
        from policy_wallet import profiles
        from . import auth
        owner = auth._A.admin if auth.role() == "admin" else None
        all_w = profiles.list_profiles()
        visible = [w for w in all_w if profiles.belongs_to(w, owner)] if owner else all_w
        # wallet: the account address (public, from the local profile), shown on the account screen
        return [{"id": w["id"], "label": w["label"], "has_contract": bool(w.get("wallet")), "chain_id": w.get("chain_id"),
                 "wallet": w.get("wallet") if isinstance(w.get("wallet"), str) else None}
                for w in visible]
    except Exception:   # noqa: BLE001 - shown as "no wallets"; Admin reports the real problem
        return []


def _find_wallet(name: str) -> dict:
    """A wallet by its name (case-insensitive) or its id. Names are not unique, ids are."""
    from policy_wallet import profiles
    want = name.strip().lower()
    every = profiles.list_profiles()
    # The name first: an id such as "twin" must not silently pick one of two wallets both called "Twin".
    found = [w for w in every if str(w["label"]).strip().lower() == want] or [w for w in every if w["id"] == want]
    if not found:
        raise EngineError("refused", f"No wallet is called {name.strip()!r}. Wallets are created in Admin.")
    if len(found) > 1:
        ids = ", ".join(w["id"] for w in found)
        raise EngineError("refused", f"Several wallets are called {name.strip()!r}. Type its id instead: {ids}.")
    return found[0]


def _check_password(pid: str, password: str) -> None:
    """Decrypt the session key to prove the password, then drop it. Wrong guesses are counted per wallet."""
    key = _decrypt_session(pid, password)
    del key   # never kept: each payment decrypts again with the password typed on its approval card


def _decrypt_session(pid: str, password: str) -> bytes:
    """The wallet's session key, decrypted with `password`. Wrong guesses are counted per wallet (and lock it)."""
    from policy_wallet import config, profiles
    from policy_wallet.keystore import Keystore, KeystoreError, decrypt_key
    now = time.time()
    fails, until = _P.login_fails.get(pid, (0, 0.0))
    if until > now:
        raise EngineError("locked", f"Too many wrong passwords. Try again in {int(until - now) // 60 + 1} min.")
    try:
        ks = Keystore.load(config.paths_in(profiles.folder(pid)).keystore)
    except (KeystoreError, profiles.ProfileError) as e:
        raise EngineError("refused", f"This wallet's session key cannot be read: {e}") from None
    try:
        key = decrypt_key(ks, password)
    except KeystoreError:
        fails += 1
        locked = now + LOGIN_LOCK_S if fails >= LOGIN_FAILS_BEFORE_LOCK else 0.0
        _P.login_fails[pid] = (0 if locked else fails, locked)
        tail = (f" Login is locked for {LOGIN_LOCK_S // 60} min." if locked
                else f" {LOGIN_FAILS_BEFORE_LOCK - fails} attempt(s) left before login is locked.")
        raise EngineError("bad_password", "Wrong password." + tail) from None
    _P.login_fails.pop(pid, None)
    return key


def _logout(reason: str) -> None:
    with _P.lock:
        _drop_flow(reason)
        _P.use, _P.login = False, None
        _invalidate()
    _end_user_state()


def _end_user_state() -> None:
    """Logout / account switch: what the last user left in engine memory must not reach the next one
    (an open conversation draft, Gmail mock mode and the account shown for Gmail)."""
    try:
        from . import conversation, gmail
        conversation._C.conv = None
        gmail.on_logout()
    except Exception:   # noqa: BLE001 - logout itself must not fail
        log_exception()


def _verify_session_onchain(w: dict) -> None:
    """Verify the wallet's session is valid both locally and on-chain before allowing session login."""
    from . import starknet_views
    return starknet_views.verify_session(w)


def op_login(params: dict, event) -> dict:
    from policy_wallet import config, profiles
    name = _str(params, "name", max_len=MAX_NAME_CHARS)
    password = params.get("password")
    if not isinstance(password, str) or not password:
        raise EngineError("bad_request", "Type the wallet's password.")
    if len(password) > MAX_PASSWORD_CHARS:
        raise EngineError("bad_request", "password too long")
    w = _find_wallet(name)
    if not w.get("wallet"):
        raise EngineError("refused", f"{w['label']} has no contract yet. Finish its setup in Admin first.")
    _check_password(w["id"], password)
    _verify_session_onchain(w)
    password = None
    with _P.lock:
        if config.active_profile() != w["id"]:
            on_profile_change()                  # cancels an open payment of the previous wallet, in its own audit
            try:
                profiles.set_active(w["id"])
            except profiles.ProfileError as e:
                raise EngineError("refused", str(e)) from None
        _P.use, _P.login = True, w["id"]
        _invalidate()
    from . import auth
    auth.on_session_login()
    return op_status({}, event)


def op_logout(params: dict, event) -> dict:
    _logout("logged out")
    return op_status({}, event)


def op_freeze(params: dict, event) -> dict:
    """Emergency freeze: blocks signing in this app at once, no password (the PAUSED file of the active wallet).
    Pausing the account on-chain is the request 'freeze my wallet', approved like a payment."""
    config = _pw()[0]
    try:
        _signer().freeze_offchain("native-ui")
    except EngineError:   # no signer (e.g. RPC down): still write the switch, so nothing can be signed later
        config.Paths.paused.parent.mkdir(parents=True, exist_ok=True)
        config.Paths.paused.write_text('{"by": "native-ui"}\n', encoding="utf-8")
    _invalidate()
    return op_status({}, event)


def on_profile_change() -> None:
    """admin.activate / admin.archive (and login to another wallet): the cached signer belongs to the old wallet,
    and the user was logged in to that wallet, not to the new one."""
    with _P.lock:
        _drop_flow("the active wallet changed")
        _P.signer, _P.signer_key = None, None
        _P.use, _P.login = False, None
        _invalidate()


# ---- account home: each wallet at a glance -------------------------------------------------------------------------

def _last_payment(pid: str) -> dict | None:
    """The newest payment this wallet's session key broadcast, from its local log (no RPC)."""
    from policy_wallet import profiles
    from policy_wallet.history import activity
    from . import payment_log
    try:
        rows = activity(profiles.folder(pid) / "audit.jsonl", chain.active().native_symbol)
    except Exception:   # noqa: BLE001 - an unreadable log shows as no payment
        return None
    if not rows:
        return None
    h = rows[-1]
    return {"to": h.get("to"), "amount": h.get("amount"), "time": payment_log.local_time(h.get("confirmed_at"))}


def op_overview(params: dict, event) -> dict:
    """The account home's wallet rows: per wallet of the logged-in admin, its balance, today's spend and limit
    (starknet_views.summary, each read on its own through the configured RPC) and its last payment (local log). A
    wallet whose read fails carries `error`."""
    from policy_wallet.rpc import RpcError
    from . import auth, starknet_views
    if auth.role() != "admin":
        raise EngineError("login_required", "Log in as the admin first.")
    rows = []
    for w in _wallets():
        row = {"id": w["id"], "last": _last_payment(w["id"])}
        if w.get("wallet"):
            try:
                row.update(starknet_views.summary(w["id"], w["wallet"]))
            except Exception as e:   # noqa: BLE001 - the RPC is down: this row says so, the names still show
                row["error"] = "unreadable" if isinstance(e, (RpcError, EngineError, ValueError, OSError)) \
                    else type(e).__name__
        rows.append(row)
    return {"wallets": rows, "egress": None}


OPS = {
    "pw.status": op_status,
    "pw.overview": op_overview,
    "pw.login": op_login,
    "pw.logout": op_logout,
    "pw.approve": op_approve,
    "pw.retry": op_retry,
    "pw.decline": op_decline,
    "pw.dismiss": op_dismiss,
    "pw.freeze": op_freeze,
    "pw.book.add": op_book_add,
    "pw.chain.details": op_chain_details,
    "pw.payments.chain": op_payments_chain,
    "pw.book.remove": op_book_remove,
}
