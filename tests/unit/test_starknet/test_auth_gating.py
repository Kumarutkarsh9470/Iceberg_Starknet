"""Who may call which engine op (iceberg_engine.auth.check): nobody logged in reaches only the login ops; the admin
cannot run requests or approve payments; a session cannot use admin ops; the approval card's buttons are session ops."""
import pytest

from iceberg_engine import EngineError, auth, payments


@pytest.fixture
def as_role(monkeypatch):
    def set_role(role):
        monkeypatch.setattr(payments._P, "use", "p1" if role == "session" else None, raising=False)
        monkeypatch.setattr(auth._A, "admin", "0x" + "1" * 64 if role == "admin" else None)
        monkeypatch.setattr(auth._A, "admin_seen", 0.0)
    return set_role


def refused(op):
    try:
        auth.check(op)
    except EngineError as e:
        return e.code
    return None


def test_logged_out_reaches_only_the_login_ops(as_role):
    as_role(None)
    for op in ("run", "history.list", "rules.list", "admin.list", "pw.approve", "pw.book.add", "conv.start"):
        assert refused(op) == "login_required", op
    for op in ("auth.status", "auth.admin.begin", "pw.status", "pw.login", "status"):
        assert refused(op) is None, op


def test_the_admin_cannot_run_or_approve(as_role):
    as_role("admin")
    for op in ("run", "pw.approve", "pw.book.add", "conv.start", "gmail.connect", "pw.chain.details"):
        assert refused(op) == "forbidden", op
    for op in ("admin.list", "admin.book.add", "rules.propose", "history.list"):
        assert refused(op) is None, op


def test_a_session_cannot_use_admin_ops(as_role):
    as_role("session")
    for op in ("admin.list", "admin.deploy", "admin.book.add"):
        assert refused(op) == "forbidden", op
    for op in ("run", "conv.start", "rules.propose", "pw.freeze"):
        assert refused(op) is None, op


def test_an_op_listed_nowhere_is_refused_for_everyone(as_role):
    for role in (None, "admin", "session"):
        as_role(role)
        assert refused("pw.nft_preview") is not None, role      # an op of the removed Ethereum wallet


def test_the_approval_card_buttons_are_session_ops():
    for op in ("pw.approve", "pw.decline", "pw.dismiss", "pw.retry"):
        assert op in auth.SESSION, op
