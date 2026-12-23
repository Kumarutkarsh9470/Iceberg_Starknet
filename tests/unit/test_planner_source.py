"""iceberg_engine.planner_source: one planner source for the whole session (local, or the Cloud key's model)."""

# TUNABLE PARAMETERS
PASSWORD = "device-pass"

import pytest

from llm import PLLMUnavailable, ollama_chat
from llm import cloud


@pytest.fixture
def device(tmp_path):
    (tmp_path / "config.json").write_text("{}", encoding="utf-8")
    (tmp_path / "group.json").write_text("{}", encoding="utf-8")
    return tmp_path


@pytest.fixture
def source():
    from iceberg_engine import planner_source
    planner_source.set_local()
    yield planner_source
    planner_source.set_local()


def test_the_default_is_the_local_planner(source):
    assert source.state() == {"source": "local"}
    planner = source.make()
    assert planner.chat is ollama_chat
    assert getattr(planner, "record_provider", None) is None


def test_the_cloud_needs_consent_and_a_joined_device(source, device, tmp_path):
    from security.outbound import OutboundRefused
    with pytest.raises(OutboundRefused):
        source.set_cloud(str(device), PASSWORD, None, consent=None)
    with pytest.raises(ValueError, match="has not joined"):
        source.set_cloud(str(tmp_path / "nowhere"), PASSWORD, None, consent=True)
    with pytest.raises(ValueError, match="password"):
        source.set_cloud(str(device), "", None, consent=True)
    with pytest.raises(ValueError, match="cloud model must be one of"):
        source.set_cloud(str(device), PASSWORD, "some/other-model", consent=True)
    assert source.state() == {"source": "local"}


def test_every_planner_comes_from_the_cloud_once_it_is_set(source, device):
    state = source.set_cloud(str(device), PASSWORD, cloud.CLOUD_MODELS[1], consent=True)
    assert state == {"source": "cloud", "model": cloud.CLOUD_MODELS[1], "dir": str(device)}
    assert "password" not in state
    planner = source.make(questions=((1, "How much?"),), previous_plan={"kind": "plan"})
    assert isinstance(planner.chat, source.FallbackChat)
    assert planner.route_chat is ollama_chat   # routing stays local
    assert planner.questions == ((1, "How much?"),)
    record = {}
    planner.record_provider(record)
    assert record["planner_provider"]["model"] == cloud.CLOUD_MODELS[1]
    assert "fallback" not in record["planner_provider"]
    assert source.make(reviewed_transfer="send 1 ETH to bob").reviewed_transfer == "send 1 ETH to bob"


def test_private_mode_always_plans_locally(source, device):
    source.set_cloud(str(device), PASSWORD, None, consent=True)
    planner = source.make(private=True)
    assert planner.chat is ollama_chat and getattr(planner, "record_provider", None) is None


def test_set_local_turns_the_cloud_off(source, device):
    source.set_cloud(str(device), PASSWORD, None, consent=True)
    assert source.set_local() == {"source": "local"}
    assert source.make().chat is ollama_chat


def test_a_failing_cloud_call_falls_back_to_the_local_planner_for_the_rest_of_the_run(source):
    calls, notices = [], []

    def cloud_call(s, u, schema):
        calls.append("cloud")
        raise PLLMUnavailable("planner (cloud): chat: HTTP status 402 Key limit exceeded")

    def local_call(s, u, schema):
        calls.append("local")
        return "{}"

    chat = source.FallbackChat(cloud_call, local_call)
    chat.on_fallback = notices.append
    assert chat("s", "u", {}) == "{}"
    assert chat("s", "u", {}) == "{}"
    assert calls == ["cloud", "local", "local"]          # the cloud is not retried within the run
    assert notices == [chat.failed] and "402" in chat.failed


def test_the_fallback_is_in_the_run_record(source, device, monkeypatch):
    planner = source.cloud_planner(str(device), PASSWORD, cloud.CLOUD_MODEL)
    planner.chat.failed = "planner (cloud): no answer within 180s"
    record = {}
    planner.record_provider(record)
    assert record["planner_provider"]["fallback"] == {"to": "local", "why": "planner (cloud): no answer within 180s"}


def test_other_errors_are_not_swallowed(source):
    def broken(s, u, schema):
        raise RuntimeError("bug")

    with pytest.raises(RuntimeError):
        source.FallbackChat(broken, lambda *a: "{}")("s", "u", {})


def test_without_fallback_the_failure_reaches_the_run(source, monkeypatch):
    monkeypatch.setattr(source, "FALLBACK_TO_LOCAL", False)

    def cloud_call(s, u, schema):
        raise PLLMUnavailable("down")

    with pytest.raises(PLLMUnavailable):
        source.FallbackChat(cloud_call, lambda *a: "{}")("s", "u", {})


def test_engine_ops_set_and_read_the_source(source, device):
    from iceberg_engine import OPS, EngineError
    assert OPS["planner.get"]({}, None) == {"source": "local"}
    with pytest.raises(EngineError):
        OPS["planner.set"]({"source": "elsewhere"}, None)
    with pytest.raises(EngineError) as off:
        OPS["planner.set"]({"source": "cloud", "dir": str(device), "password": PASSWORD}, None)
    assert off.value.code == "cloud_off"
    got = OPS["planner.set"]({"source": "cloud", "dir": str(device), "password": PASSWORD, "consent": True}, None)
    assert got["source"] == "cloud" and OPS["planner.get"]({}, None) == got
    assert OPS["planner.set"]({"source": "local"}, None) == {"source": "local"}


def test_the_conversation_builds_its_planners_from_the_source():
    """Re-plans after an answer and reviewed drafts used a bare PLLM() (always local) before."""
    import inspect

    from iceberg_engine import conversation
    text = inspect.getsource(conversation)
    assert "PLLM(" not in text.split('"""', 2)[2]   # past the module docstring
    assert text.count("planner_source.make(") == 2
