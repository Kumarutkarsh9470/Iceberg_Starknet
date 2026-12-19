"""P0-4: pairing and unlocking a phone wallet send the phone's secret through a page served over plain HTTP on the
local network, so each one is refused until the user acknowledges that (allow_plain_http)."""

import pytest

import iceberg_engine as eng
from iceberg_engine import phone


def test_pairing_is_refused_with_the_warning_by_default():
    with pytest.raises(eng.EngineError) as e:
        phone.op_enroll_begin({"label": "Phone", "chain_id": 31337}, None)
    assert e.value.code == "plain_http" and "plain HTTP" in str(e.value)


def test_the_acknowledgement_must_be_a_boolean():
    with pytest.raises(eng.EngineError) as e:
        phone.op_enroll_begin({"label": "Phone", "chain_id": 31337, "allow_plain_http": "yes"}, None)
    assert e.value.code == "bad_request"


def test_acknowledged_pairing_reaches_the_bridge(monkeypatch):
    seen = []
    monkeypatch.setattr(phone, "_begin", lambda purpose, info, check=None: seen.append(purpose) or {"token": "t"})
    assert phone.op_enroll_begin({"label": "Phone", "chain_id": 31337, "allow_plain_http": True}, None) == {"token": "t"}
    assert seen == ["enroll"]


def test_unlock_is_refused_by_default(monkeypatch):
    monkeypatch.setattr(phone, "_phone_wallet", lambda name: {"id": "w1", "label": name, "phone": {"eid": "e", "check": "c"}})
    with pytest.raises(eng.EngineError) as e:
        phone.op_unlock_begin({"name": "Phone"}, None)
    assert e.value.code == "plain_http"
