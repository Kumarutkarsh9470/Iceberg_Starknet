"""Cloud key demo: the planner's model call goes to `device.mjs chat` (an unlinkable OpenRouter key)."""

# TUNABLE PARAMETERS
PASSWORD = "device-pass"
REPLY = '{"kind": "clarify", "question": "Who?"}'

import json
import subprocess

import pytest

from llm import PLLMUnavailable
from llm import cloud


@pytest.fixture
def device(tmp_path):
    (tmp_path / "config.json").write_text("{}", encoding="utf-8")
    (tmp_path / "group.json").write_text("{}", encoding="utf-8")
    return tmp_path


def _fake_run(seen, code=0, out=REPLY, err=""):
    def run(args, **kw):
        seen.append((args, kw))
        return subprocess.CompletedProcess(args, code, out, err)
    return run


def test_call_goes_to_device_chat_with_password_in_env_not_args(device, monkeypatch):
    seen = []
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run(seen))
    chat = cloud.cloud_chat(str(device), PASSWORD)
    assert chat("SYSTEM", "USER", {"type": "object"}) == REPLY
    args, kw = seen[0]
    assert args[1:4] == [str(cloud.DEVICE_SCRIPT), "chat", "--dir"] and str(device) in args
    assert PASSWORD not in " ".join(args) and kw["env"]["DEVICE_PASSWORD"] == PASSWORD
    assert json.loads(kw["input"]) == {"system": "SYSTEM", "user": "USER", "schema": {"type": "object"}}


def test_a_failed_call_is_a_planner_outage(device, monkeypatch):
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run([], code=1, out="", err="chat: HTTP status 402 no credits"))
    with pytest.raises(PLLMUnavailable, match="402"):
        cloud.cloud_chat(str(device), PASSWORD)("s", "u", {})


def test_a_failure_shows_the_real_error_not_the_stack(device, monkeypatch):
    # what device.mjs prints when the member CLI fails: a fail line on stdout, a stack trace on stderr
    out = '@@{"step":"chat","state":"fail","detail":"node cli.ts failed: error: chat: HTTP status 401 User not found."}\n'
    err = "Error: node cli.ts failed: ...\n    at runOnce (file:///device.mjs:970:17)\n    at async asyncRunEntryPointWithESMLoader (node:internal/modules/run_main:105:5)\n"
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run([], code=1, out=out, err=err))
    with pytest.raises(PLLMUnavailable, match="HTTP status 401 User not found"):
        cloud.cloud_chat(str(device), PASSWORD)("s", "u", {})
    assert cloud.failure("", err) == "Error: node cli.ts failed: ..."     # no fail line: the stack's own message


def test_a_top_level_anyof_schema_is_sent_wrapped_and_the_reply_unwrapped(device, monkeypatch):
    from llm import planner
    seen = []
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run(seen, out=json.dumps({"reply": json.loads(REPLY)})))
    schema = planner.plan_json_schema()
    assert "anyOf" in schema and schema.get("type") != "object"      # what OpenAI refused with HTTP 400
    reply = cloud.cloud_chat(str(device), PASSWORD)("s", "u", schema)
    assert json.loads(reply) == json.loads(REPLY)
    sent = json.loads(seen[0][1]["input"])["schema"]
    assert sent["type"] == "object" and sent["properties"]["reply"] == cloud._strict(schema)[0]
    assert sent["required"] == ["reply"]
    # a model that ignores the wrapper and answers the plan directly is passed through unchanged
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run([], out=REPLY))
    assert json.loads(cloud.cloud_chat(str(device), PASSWORD)("s", "u", schema)) == json.loads(REPLY)
    # an object schema is sent as it is
    seen.clear()
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run(seen))
    cloud.cloud_chat(str(device), PASSWORD)("s", "u", {"type": "object"})
    assert json.loads(seen[0][1]["input"])["schema"] == {"type": "object"}


def test_device_must_have_joined_a_group(tmp_path):
    with pytest.raises(ValueError):
        cloud.cloud_chat(str(tmp_path), PASSWORD)


@pytest.mark.parametrize("bad", ["x", {"dir": "C:/d"}, {"dir": "C:/d", "password": 1},
                                 {"dir": "C:/d", "password": "p", "extra": 1}])
def test_engine_refuses_malformed_cloud_param(bad):
    from iceberg_engine import EngineError, _cloud_planner
    with pytest.raises(EngineError):
        _cloud_planner(bad)


def test_engine_cloud_param_gives_a_planner_on_the_cloud_chat(device, monkeypatch):
    from iceberg_engine import EngineError, _cloud_planner
    with pytest.raises(EngineError):   # P0-1: off unless the user starts this run with consent
        _cloud_planner({"dir": str(device), "password": PASSWORD})
    planner = _cloud_planner({"dir": str(device), "password": PASSWORD, "consent": True})
    from iceberg_engine.planner_source import FallbackChat
    from llm import ollama_chat
    from llm.redact import RedactingChat
    assert planner.route_chat is ollama_chat   # the intent router stays on the local model
    assert isinstance(planner.chat, FallbackChat) and planner.chat.fallback is ollama_chat
    assert isinstance(planner.chat.primary, RedactingChat) and planner.chat.primary.local is ollama_chat
    assert planner.for_wallet("policy_wallet").chat is planner.chat
    record = {}
    planner.record_provider(record)
    assert record["planner_provider"]["kind"] == "cloud"
    assert record["planner_provider"]["redacted"] is True and record["planner_provider"]["sent"] == []
    assert record["planner_provider"]["model"] == cloud.CLOUD_MODEL
    assert _cloud_planner(None) is None
    with pytest.raises(EngineError, match="Private mode"):   # its prompt holds the private recipients' names
        _cloud_planner({"dir": str(device), "password": PASSWORD, "consent": True}, private=True)


def test_a_run_may_pick_a_listed_cloud_model_and_history_records_it(device, monkeypatch):
    from iceberg_engine import EngineError, _cloud_planner
    seen = []
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run(seen))
    picked = cloud.CLOUD_MODELS[1]
    planner = _cloud_planner({"dir": str(device), "password": PASSWORD, "consent": True, "model": picked})
    record = {}
    planner.record_provider(record)
    assert record["planner_provider"]["model"] == picked
    cloud.cloud_chat(str(device), PASSWORD, picked)("s", "u", {"type": "object"})
    args = seen[0][0]
    assert args[args.index("--model") + 1] == picked
    with pytest.raises(EngineError, match="cloud model must be one of"):
        _cloud_planner({"dir": str(device), "password": PASSWORD, "consent": True, "model": "some/other-model"})


def _strict_problems(node, path="$"):
    """What OpenAI strict structured outputs refuse: an object whose properties are not all required, or without
    additionalProperties false; a keyword it does not accept."""
    out = []
    if isinstance(node, list):
        for i, x in enumerate(node):
            out += _strict_problems(x, f"{path}[{i}]")
    elif isinstance(node, dict):
        out += [f"{path}: {k}" for k in node if k in ("minLength", "maxLength", "allOf", "oneOf", "if", "patternProperties")]
        if isinstance(node.get("properties"), dict):
            if set(node["properties"]) != set(node.get("required") or ()):
                out.append(f"{path}: optional properties")
            if node.get("additionalProperties") is not False:
                out.append(f"{path}: additionalProperties")
            for name, sub in node["properties"].items():
                out += _strict_problems(sub, f"{path}.{name}")
        for k, v in node.items():
            if k != "properties":
                out += _strict_problems(v, f"{path}/{k}")
    return out


@pytest.mark.parametrize("policy_edit", [False, True])
def test_the_planner_schema_is_sent_in_strict_form(policy_edit):
    from llm import planner
    schema = planner.plan_json_schema(policy_edit)
    assert _strict_problems(schema), "the planner's own schema has optional fields: this test checks the transform"
    sent, optional = cloud._strict(cloud._wrap(schema)[0])
    assert _strict_problems(sent) == []
    assert {"when", "nth", "unit"} <= optional


def test_strict_nulls_are_dropped_before_the_planner_reads_the_reply(device, monkeypatch):
    from llm import planner
    schema = planner.plan_json_schema()
    step = {"fn": "send", "when": None, "args": {"to": {"span": {"segment": 0, "text": "bob", "nth": None}}}}
    reply = json.dumps({"reply": {"kind": "plan", "steps": [step]}})
    monkeypatch.setattr(cloud.app_paths, "node_bin", lambda: "node")
    monkeypatch.setattr(cloud.subprocess, "run", _fake_run([], out=reply))
    got = json.loads(cloud.cloud_chat(str(device), PASSWORD)("s", "u", schema))
    assert got == {"kind": "plan", "steps": [{"fn": "send", "args": {"to": {"span": {"segment": 0, "text": "bob"}}}}]}


def test_a_property_that_may_already_be_null_keeps_its_null():
    schema = {"type": "object", "properties": {"a": {"type": ["string", "null"]}, "b": {"type": "string"}},
              "required": ["b"], "additionalProperties": False}
    sent, optional = cloud._strict(schema)
    assert sent["required"] == ["a", "b"] and optional == frozenset()
    assert json.loads(cloud._decode('{"a": null, "b": "x"}', False, optional)) == {"a": None, "b": "x"}
