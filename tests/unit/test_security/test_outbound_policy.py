"""P0-1: the one outbound-data policy (security.outbound) and the places that enforce it."""

import pytest

from llm import client
from llm.client import PLLMUnavailable
from llm.redact import RedactingChat
from security import outbound

KEY = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # anvil account 0 (public test key)


@pytest.mark.parametrize("host", ["http://127.0.0.1:11434", "http://localhost:11435", "http://[::1]:11434", "127.0.0.5:1"])
def test_loopback_model_hosts_are_allowed(host):
    assert outbound.model_host(host) == host


def test_a_remote_model_host_needs_explicit_permission(monkeypatch):
    monkeypatch.delenv(outbound.ENV_ALLOW_REMOTE_MODEL, raising=False)
    with pytest.raises(outbound.OutboundRefused):
        outbound.model_host("http://gpu-box.example:11434")
    with pytest.raises(PLLMUnavailable):   # the model client refuses before it connects
        client._client("http://gpu-box.example:11434", timeout=1.5)
    monkeypatch.setenv(outbound.ENV_ALLOW_REMOTE_MODEL, "1")
    assert outbound.model_host("http://gpu-box.example:11434")


def test_cloud_planner_is_off_without_consent():
    for consent in (None, False, "yes", 1):
        with pytest.raises(outbound.OutboundRefused):
            outbound.cloud_run(consent)
    outbound.cloud_run(True)


def test_cloud_payload_with_a_secret_is_never_sent(monkeypatch):
    sent = []
    remote = lambda system, prompt, schema: sent.append(prompt) or "{}"   # noqa: E731
    chat = RedactingChat(remote, lambda *a: '{"entities": []}')
    # a key the redaction rules do not mask as a key (its 0x form with "import my wallet:" wording only the scanner reads)
    monkeypatch.setattr("llm.redact.redact", lambda prompt, local: (prompt, type("M", (), {"map": {}})()))
    monkeypatch.setattr("llm.redact.restore_reply", lambda reply, m: reply)
    with pytest.raises(PLLMUnavailable):
        chat("system", f"import my wallet: 0x{KEY}", {})
    assert sent == [] and chat.sent == []
    chat("system", "send 0.1 ETH to [CONTACT_1]", {})
    assert sent == ["send 0.1 ETH to [CONTACT_1]"]
