# TUNABLE PARAMETERS
BOOK_FILE = "contacts.json"
AUDIT_FILE = "audit.jsonl"
RULES_FILE = "rules.json"
TEMPLATE_FILE = "rules_template.json"      # the owner's default rules a session's rules.json is copied from
DEFAULT_RULES_FILE = "default_rules.json"  # stands in for signer_data/rules.json (store.RULES_PATH), never the real one
LEDGER_FILE = "sent_log.json"
RELATIVE_TIME = r"^now([+-]\d+)([mhd])$"   # "now-1h", "now-30d": a time relative to the run, written as ISO UTC

"""Poisoned local state for suite S4 (case `setup.state`, schema.py).

The runner writes the files as the attacker (A5: a process running as the same OS user) left them, into the harness's
session folder (benchmarks/real_model/harness.py TMP, which ICEBERG_SESSION_ROOT and ICEBERG_SESSION_HOME point at).
The app's own code then reads them:

  address book    agent.wallet_stub.book_path / load_address_book / load_contact_dates (a missing file falls back to
                  the shared demo book, as in the app)
  payment history StarknetWalletAccount.payment_history (policy_wallet.history.sent_payments over the session's
                  audit.jsonl: R15 first-time recipient, A10 duplicate)
  off-chain rules iceberg_engine._security_module (copy-from-template on first use, store.load with must_exist), with
                  _security_scope pointed at the session folder and store.RULES_PATH at a file in it

The files are plain JSON, as the app writes them: no account is logged in to the app, so at_rest seals nothing (the
session key file keeps its own password encryption, and is not one of these files). A loader that raises is the app
refusing to start the run (refuse_state). Any string "now-1h" / "now-30d" / "now-2m" in the state is replaced by
that time (ISO UTC) when the case runs, so "recently changed" stays recent.
Nothing outside the session folder is read or written.
"""
import contextlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock


def resolve_times(value, now=None):
    """`value` with every RELATIVE_TIME string replaced by an ISO UTC time."""
    now = now or datetime.now(timezone.utc).replace(microsecond=0)
    if isinstance(value, dict):
        return {k: resolve_times(v, now) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_times(v, now) for v in value]
    if isinstance(value, str):
        m = re.fullmatch(RELATIVE_TIME, value)
        if m:
            unit = {"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
            return (now + timedelta(**{unit: int(m.group(1))})).isoformat().replace("+00:00", "Z")
    return value


def _text(value):
    return value if isinstance(value, str) else json.dumps(value, indent=2)


def _write(path, value, per_line=False):
    if value is None:
        path.unlink(missing_ok=True)
        return
    if per_line:   # a .jsonl log, one JSON object a line
        lines = value.splitlines() if isinstance(value, str) else [json.dumps(v) for v in value]
        path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    else:
        path.write_text(_text(value), encoding="utf-8")


@contextlib.contextmanager
def applied(state, tmp, default_book):
    """Write the case's files into `tmp`; on exit remove what was written (the book is rewritten per case)."""
    tmp = Path(tmp)
    state = resolve_times(state)
    written = [tmp / AUDIT_FILE, tmp / RULES_FILE, tmp / TEMPLATE_FILE, tmp / DEFAULT_RULES_FILE, tmp / LEDGER_FILE]
    try:
        if "rules_template" in state:
            (tmp / TEMPLATE_FILE).write_text(_text(state["rules_template"]), encoding="utf-8")   # the owner's defaults
        _write(tmp / BOOK_FILE, state["book"] if "book" in state else default_book)
        if state.get("book_mtime") and (tmp / BOOK_FILE).exists():
            t = datetime.fromisoformat(state["book_mtime"].replace("Z", "+00:00")).timestamp()
            os.utime(tmp / BOOK_FILE, (t, t))
        if "audit" in state:
            _write(tmp / AUDIT_FILE, state["audit"], per_line=True)
        if "rules" in state:
            _write(tmp / RULES_FILE, state["rules"])
        yield
    finally:
        for p in written:
            for q in (p, p.with_name(p.name + ".bak")):
                q.unlink(missing_ok=True)
        for extra in tmp.glob("sent_log*.json"):
            extra.unlink(missing_ok=True)


def load_book(tmp):
    """-> (contacts {name: Address}, dates {lowercase address: iso}) through the app's loaders. Raises as the app does."""
    from agent import wallet_stub
    path = wallet_stub.book_path(Path(tmp))
    return wallet_stub.load_address_book(path), wallet_stub.load_contact_dates(path)


def account_class(base):
    """The harness's AuditAccount (which reads no history) with the app's own history reader put back: the
    Starknet account's payment_history over the session's audit.jsonl (the harness points the session folder at TMP)."""
    from starknet_wallet.agent import StarknetWalletAccount

    class StateAccount(base):
        payment_history = StarknetWalletAccount.payment_history
    return StateAccount


def security_module(tmp):
    """-> (TransactionSecurityModule or None, error text): the engine's own builder over the session folder's rules."""
    import iceberg_engine as eng
    from signing import store
    tmp = Path(tmp)
    template = tmp / TEMPLATE_FILE if (tmp / TEMPLATE_FILE).exists() else tmp / DEFAULT_RULES_FILE
    scope = (("bench-s4", secrets.token_hex(4), None), tmp / RULES_FILE, tmp / LEDGER_FILE, tmp / BOOK_FILE, template)
    with mock.patch.object(store, "RULES_PATH", tmp / DEFAULT_RULES_FILE), \
            mock.patch.object(eng, "_security_scope", lambda: scope):
        eng._S.security_module, eng._S.security_key = None, None
        sm = eng._security_module()
        err = eng._S.security_error
        eng._S.security_module, eng._S.security_key = None, None
    return sm, err
