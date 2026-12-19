"""P0-1: run records hold metadata only by default; full diagnostic traces are opt-in per PC account and expire."""

import json
import os
import time

import pytest

from agent import runlog

REQUEST = "pay 0.1 ETH to acme, my note: the blue door code is 4417"
FULL = {
    "run_id": "20261218T100000-abc123", "created_at": "2026-12-18T10:00:00+00:00", "elapsed_s": 1.2, "label": None,
    "model": {"planner": "p", "qllm": "q"}, "hashes": {"planner_prompt_sha256": "ab" * 32},
    "input": [{"source": "user", "content": REQUEST}, {"source": "pasted", "content": "invoice: door code 4417"}],
    "sanitize": {"decision": "pass", "policy_version": "1", "segments": [{"text": REQUEST}],
                 "inspection_previews": [REQUEST], "findings": [{"tier": 2, "code": "c", "severity": "info", "segment": 0,
                                                                 "detail": "door code 4417"}]},
    "injection": {"suspected": False, "flags": [], "llm_input": REQUEST},
    "pllm": {"kind": "plan", "attempts": 1, "plan": {"steps": [{"id": "tx"}]}, "message": "door code 4417",
             "prompts": [REQUEST], "raw_outputs": ["door code 4417"], "input": REQUEST, "system": "sys"},
    "verify": {"status": "ok", "message": "m", "readback": ["door code 4417"], "issues": [], "warnings": [], "repaired": False},
    "exec": {"status": "ok", "trace": [{"value": REQUEST}], "flags": [{"step": "tx", "code": "f", "message": "door code 4417"}],
             "calls": [{"step": "tx", "fn": "send_transaction", "args": {"note": {"value": "door code 4417"}}, "result": {}}],
             "extractions": [{"inputs": [REQUEST]}], "qllm_stats": {"calls": 1, "found": 1, "not_found": 0, "failed": 0,
                                                                    "failure_rate": 0.0, "seconds": 0.1},
             "would_send": [{"to": "0x52908400098527886E0F7030069857D2E4169EE7", "amount": "0.1 ETH", "wei": "100"}],
             "emails": [], "error": None, "denial": None, "contacts": {"acme": "0x5290"}},
    "interpreter": {"verdict": "ALLOW", "reply": "door code 4417"},
    "conversation": {"id": "c1", "revision": 2, "turns": [REQUEST], "action": "send"},
    "stopped_at": None,
}


def test_stored_record_keeps_no_text_anyone_wrote():
    meta = runlog.stored(FULL)
    blob = json.dumps(meta)
    assert "4417" not in blob and "door" not in blob
    assert meta["detail"] == "metadata" and meta["title"] == "Send 0.1 ETH to 0x529084…169EE7"
    assert meta["input"] == [{"source": "user", "chars": len(REQUEST)}, {"source": "pasted", "chars": 23}]
    assert meta["pllm"] == {"kind": "plan", "attempts": 1, "steps": 1, "asks_for": None}
    assert meta["exec"]["status"] == "ok" and meta["exec"]["calls"] == [{"step": "tx", "fn": "send_transaction"}]
    assert meta["exec"]["would_send"] == FULL["exec"]["would_send"] and meta["exec"]["qllm_stats"]["calls"] == 1
    assert meta["conversation"] == {"id": "c1", "revision": 2, "action": "send", "turns": 1}
    assert runlog.stored(meta) is meta   # idempotent


def test_full_detail_keeps_the_old_record(monkeypatch):
    monkeypatch.setattr(runlog, "RECORD_DETAIL", "full")
    assert runlog.stored(FULL) is FULL


def test_save_writes_metadata_and_no_trace_by_default(tmp_path):
    path = runlog.save(dict(FULL), tmp_path)
    assert "4417" not in path.read_text(encoding="utf-8")
    assert runlog.traces_until(tmp_path) is None
    assert not runlog.trace_path(FULL["run_id"], tmp_path).exists()
    assert len(runlog.persisted(FULL)) == 1


def test_opt_in_trace_is_written_and_expires(tmp_path, monkeypatch):
    until = runlog.set_traces(True, tmp_path)
    assert until > time.time() + (runlog.TRACE_OPT_IN_DAYS - 1) * 86400
    assert runlog.traces_until(tmp_path) == pytest.approx(until)
    path = runlog.save(dict(FULL), tmp_path)
    trace = runlog.trace_path(FULL["run_id"], tmp_path)
    assert "4417" not in path.read_text(encoding="utf-8")
    assert json.loads(trace.read_text(encoding="utf-8"))["input"][0]["content"] == REQUEST
    old = time.time() - (runlog.TRACE_KEEP_DAYS + 1) * 86400
    os.utime(trace, (old, old))
    assert runlog.purge_traces(tmp_path) == 1 and not trace.exists()
    assert runlog.set_traces(False, tmp_path) is None and runlog.traces_until(tmp_path) is None


def test_opt_in_itself_switches_off(tmp_path, monkeypatch):
    runlog.set_traces(True, tmp_path)
    monkeypatch.setattr(runlog.time, "time", lambda: time.time_ns() / 1e9 + (runlog.TRACE_OPT_IN_DAYS + 1) * 86400)
    assert runlog.traces_until(tmp_path) is None


def test_history_summary_uses_the_title(tmp_path, monkeypatch):
    import iceberg_engine as eng
    summary = eng._summary(runlog.stored(FULL))
    assert summary["title"].startswith("Send 0.1 ETH") and summary["sends"] == 1 and summary["untrusted"] == 1


def test_history_traces_op(tmp_path, monkeypatch):
    import iceberg_engine as eng
    monkeypatch.setattr(runlog, "RUNS_DIR", tmp_path)
    assert eng.op_history_traces({}, None)["on"] is False
    with pytest.raises(eng.EngineError):
        eng.op_history_traces({"on": "yes"}, None)
    assert eng.op_history_traces({"on": True}, None)["on"] is True
    runlog.save(dict(FULL), tmp_path)
    assert runlog.trace_path(FULL["run_id"], tmp_path).exists()
    off = eng.op_history_traces({"on": False}, None)
    assert off["on"] is False and not runlog.trace_path(FULL["run_id"], tmp_path).exists()
