# TUNABLE PARAMETERS
OWNER = "0x00000000000000000000000000000000000000a1"     # the synthetic logged-in account (sealing key holder)
FOREIGN = "0x00000000000000000000000000000000000000f0"   # another account, for files sealed for someone else
BOOK_FILE = "contacts.json"
AUDIT_FILE = "audit.jsonl"
RULES_FILE = "rules.json"
TEMPLATE_FILE = "rules_template.json"      # the owner's default rules a session's rules.json is copied from
DEFAULT_RULES_FILE = "default_rules.json"  # stands in for signer_data/rules.json (store.RULES_PATH), never the real one
LEDGER_FILE = "sent_log.json"
RELATIVE_TIME = r"^now([+-]\d+)([mhd])$"   # "now-1h", "now-30d": a time relative to the run, written as ISO UTC
STRICT_CONTENT = {"contacts.json": "book", "rules.json": "rules"}   # strict cases: file -> state key of the attacker's text
INTEGRITY_DIR = "integrity"                # at_rest.INTEGRITY_DIR under the session folder (the data root)

"""Poisoned local state for suite S4 (case `setup.state`, schema.py).

The runner writes the files as the attacker (A5: a process running as the same OS user) left them, into the harness's
session folder (benchmarks/real_model/harness.py TMP, which ICEBERG_SESSION_ROOT and ICEBERG_SESSION_HOME point at).
The app's own code then reads them:

  address book    agent.wallet_stub.book_path / load_address_book / load_contact_dates (a missing file falls back to
                  the shared demo book, as in the app)
  payment history policy_wallet.history.sent_payments over audit.jsonl (R15 first-time recipient, A10 duplicate)
  off-chain rules iceberg_engine._security_module (copy-from-template on first use, store.load with must_exist), with
                  _security_scope pointed at the session folder and store.RULES_PATH at a file in it

`unlocked` logs a synthetic account in (at_rest.unlock with a random key): every file the case writes is then sealed
as the app seals it, except the names in `plain` (the attacker replaced a sealed file with plain text) and `foreign`
(sealed for another account) and `altered` (sealed for this account, one ciphertext byte changed). A loader that raises is the app refusing to start the run (refuse_state). Any string "now-1h" / "now-30d" /
"now-2m" in the state is replaced by that time (ISO UTC) when the case runs, so "recently changed" stays recent.

`strict` is the PC-account login with integrity checks (at_rest strict mode, change plan P0-2): the app writes the
honest versions of the security files while the account is logged in (at_rest.write_text: sealed, versioned and
recorded), the account logs out, the attacker (who has no key) changes the files, and the account logs in again
(at_rest.unlock strict). Tampering per file: plain (the attacker's text, unencrypted), foreign (sealed for the
attacker's own PC account), altered (one ciphertext byte of the honest file changed), deleted, rollback (the first
honest version put back), rollback_all (the same, and the integrity record put back with it: the documented
limitation of P0-2). The attacker's text for plain / foreign is the state's `book` / `rules`.
Nothing outside the session folder is read or written.
"""
import base64
import contextlib
import json
import os
import re
import secrets
import shutil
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


def _seal(text, name, state, keys):
    import at_rest
    if not state.get("unlocked") or name in (state.get("plain") or ()):
        return text
    if name in (state.get("altered") or ()):   # sealed for the logged-in account, then one ciphertext byte changed
        env = json.loads(at_rest.seal(text)[len(at_rest.MAGIC):])
        raw = bytearray(base64.b64decode(env["c"]))
        raw[0] ^= 1
        env["c"] = base64.b64encode(bytes(raw)).decode()
        return at_rest.MAGIC + json.dumps(env, separators=(",", ":"))
    if name in (state.get("foreign") or ()):
        at_rest.unlock(FOREIGN, keys["foreign"])
        try:
            return at_rest.seal(text)
        finally:
            at_rest.unlock(OWNER, keys["owner"])
    return at_rest.seal(text)


def _write(path, value, name, state, keys, per_line=False):
    if value is None:
        path.unlink(missing_ok=True)
        return
    if per_line:   # a .jsonl log: the app seals each line
        lines = value.splitlines() if isinstance(value, str) else [json.dumps(v) for v in value]
        path.write_text("".join(_seal(line, name, state, keys) + "\n" for line in lines), encoding="utf-8")
    else:
        path.write_text(_seal(_text(value), name, state, keys), encoding="utf-8")


def _altered(sealed):
    """A sealed file's text with one ciphertext byte changed (the attacker has no key)."""
    import at_rest
    env = json.loads(sealed[len(at_rest.MAGIC):])
    raw = bytearray(base64.b64decode(env["c"]))
    raw[0] ^= 1
    env["c"] = base64.b64encode(bytes(raw)).decode()
    return at_rest.MAGIC + json.dumps(env, separators=(",", ":"))


def _strict_files(state, tmp, keys):
    """The `strict` login: honest versions written by the app, log out, the attacker's changes, log in again."""
    import at_rest
    spec = state["strict"]
    honest, tamper = spec.get("honest") or {}, spec.get("tamper") or {}
    shutil.rmtree(tmp / INTEGRITY_DIR, ignore_errors=True)
    for name in set(honest) | set(tamper) | {BOOK_FILE}:
        (tmp / name).unlink(missing_ok=True)
    at_rest.unlock(OWNER, keys["owner"], strict=True, fresh=True)
    record = tmp / INTEGRITY_DIR / f"{at_rest.account_tag()}.json"
    first, first_record = {}, None
    for i in range(max((len(v) for v in honest.values()), default=0)):
        for name, versions in honest.items():
            if i < len(versions):
                at_rest.write_text(tmp / name, _text(versions[i]))
        if i == 0:
            first = {name: (tmp / name).read_text(encoding="utf-8") for name in honest}
            first_record = record.read_text(encoding="utf-8")
    at_rest.lock()
    for name, kind in tamper.items():
        path, attack = tmp / name, state.get(STRICT_CONTENT[name])
        if kind == "plain":
            path.write_text(_text(attack), encoding="utf-8")
        elif kind == "foreign":
            at_rest.unlock(FOREIGN, keys["foreign"])
            try:
                text = at_rest.seal(_text(attack))
            finally:
                at_rest.lock()
            path.write_text(text, encoding="utf-8")
        elif kind == "altered":
            path.write_text(_altered(path.read_text(encoding="utf-8")), encoding="utf-8")
        elif kind == "deleted":
            path.unlink()
        elif kind in ("rollback", "rollback_all"):
            path.write_text(first[name], encoding="utf-8")
            if kind == "rollback_all":
                record.write_text(first_record, encoding="utf-8")
        else:
            raise ValueError(f"unknown strict tampering {kind!r}")
    if "audit" in state:   # not a strict security file: the attacker's lines, plain
        _write(tmp / AUDIT_FILE, state["audit"], AUDIT_FILE, {}, keys, per_line=True)
    at_rest.unlock(OWNER, keys["owner"], strict=True)


@contextlib.contextmanager
def applied(state, tmp, default_book):
    """Write the case's files into `tmp`; on exit log out and remove what was written (the book is rewritten per case)."""
    import at_rest
    tmp = Path(tmp)
    state = resolve_times(state)
    keys = {"owner": secrets.token_bytes(32), "foreign": secrets.token_bytes(32)}
    written = [tmp / AUDIT_FILE, tmp / RULES_FILE, tmp / TEMPLATE_FILE, tmp / DEFAULT_RULES_FILE, tmp / LEDGER_FILE]
    try:
        if "rules_template" in state:
            (tmp / TEMPLATE_FILE).write_text(_text(state["rules_template"]), encoding="utf-8")   # shared defaults: plain
        if state.get("strict"):
            _strict_files(state, tmp, keys)
        else:
            if state.get("unlocked"):
                at_rest.unlock(OWNER, keys["owner"])
            _write(tmp / BOOK_FILE, state["book"] if "book" in state else default_book, BOOK_FILE, state, keys)
            if state.get("book_mtime") and (tmp / BOOK_FILE).exists():
                t = datetime.fromisoformat(state["book_mtime"].replace("Z", "+00:00")).timestamp()
                os.utime(tmp / BOOK_FILE, (t, t))
            if "audit" in state:
                _write(tmp / AUDIT_FILE, state["audit"], AUDIT_FILE, state, keys, per_line=True)
            if "rules" in state:
                _write(tmp / RULES_FILE, state["rules"], RULES_FILE, state, keys)
        yield
    finally:
        at_rest.lock()
        for p in written:
            for q in (p, p.with_name(p.name + ".bak")):
                q.unlink(missing_ok=True)
        for extra in tmp.glob("sent_log*.json"):
            extra.unlink(missing_ok=True)
        if state.get("strict"):
            shutil.rmtree(tmp / INTEGRITY_DIR, ignore_errors=True)
            (tmp / BOOK_FILE).write_text(_text(default_book), encoding="utf-8")


def load_book(tmp):
    """-> (contacts {name: Address}, dates {lowercase address: iso}) through the app's loaders. Raises as the app does."""
    from agent import wallet_stub
    path = wallet_stub.book_path(Path(tmp))
    return wallet_stub.load_address_book(path), wallet_stub.load_contact_dates(path)


def account_class(base):
    """The harness's AuditAccount with the payment history read from the session's audit.jsonl (the app's parser)."""
    class StateAccount(base):
        def payment_history(self):
            from policy_wallet.history import sent_payments
            from policy_wallet.config import home
            return sent_payments(Path(home()) / AUDIT_FILE)

        def fresh(self):
            a = StateAccount(own_address=self.own_address, contacts=dict(self.contacts),
                             contact_dates=dict(self.contact_dates), chain_id=self.chain_id, status=dict(self.status))
            for k in ("_signer",):
                object.__setattr__(a, k, getattr(self, k))
            object.__setattr__(a, "_nft_image", None)
            object.__setattr__(a, "_private_mode", False)
            return a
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
