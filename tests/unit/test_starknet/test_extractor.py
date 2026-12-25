"""The quarantined extractor (Q-LLM) on Starknet: it reads STRK and fri amounts in untrusted text (ETH there is a
token, not a unit), copies Starknet addresses, uses its own pinned prompt, and names Starknet's units in its messages.
On Ethereum nothing changed (tests/unit/test_llm/test_extractor.py)."""
import json

import pytest

from core import Wei, chain, parse_address, parse_amount
from llm import extractor as x

ADDR = "0x04a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3"
SHORT = "0x4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3"       # the same address, no leading zero


@pytest.fixture
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


def _reply(**fields):
    return json.dumps({"recipient_name": None, "address_index": None, "amount": None, "currency": None, **fields})


def test_the_starknet_prompt_is_pinned_and_used(starknet):
    q = x.QLLM(lambda *a: "{}")
    assert q.system_prompt == x.STARKNET_PROMPT_DOC.read_text(encoding="utf-8")
    assert '"STRK" or "fri"' in q.system_prompt and "up to 64 hex characters" in q.system_prompt
    assert "ETH" not in q.system_prompt and "40 hex" not in q.system_prompt


def test_the_starknet_prompt_differs_from_ethereums_only_in_the_address_and_unit_rules():
    eth = x.PROMPT_DOC.read_text(encoding="utf-8").splitlines()
    sn = x.STARKNET_PROMPT_DOC.read_text(encoding="utf-8").splitlines()
    assert len(eth) == len(sn)
    changed = [(a, b) for a, b in zip(eth, sn) if a != b]
    assert [a[:3] for a, _ in changed] == ["4. ", "5. "]


def test_a_changed_starknet_prompt_refuses_to_start(starknet, monkeypatch):
    monkeypatch.setattr(x, "STARKNET_PROMPT_HASH", "0" * 64)
    with pytest.raises(RuntimeError, match="Quarantined prompt tampered"):
        x.QLLM(lambda *a: "{}")


def test_schemas_take_the_chains_address_form_and_units(starknet):
    assert x.schema_for("amount")["properties"]["unit"]["enum"] == ["STRK", "fri"]
    pattern = x.schema_for("address")["properties"]["value"]["pattern"]
    assert pattern == r"^(0x[0-9a-fA-F]{50,64})?$"


def test_ethereum_schemas_are_unchanged():
    assert x.schema_for("address")["properties"]["value"]["pattern"] == r"^(0x[0-9a-fA-F]{40})?$"
    assert x.schema_for("amount")["properties"]["unit"]["enum"] == ["ETH", "gwei", "wei"]
    assert dict(x.UNIT_WORDS) == {"eth": "ETH", "ether": "ETH", "ethereum": "ETH", "gwei": "gwei", "wei": "wei"}


@pytest.mark.parametrize("text, number, unit, written", [
    ("Please pay 12.5 STRK by Friday", "12.5", "STRK", True),
    ("Amount due: 1,000 strk", "1000", "STRK", True),
    ("fee 250 fri", "250", "fri", True),
    ("Please pay 12.5 ETH by Friday", "12.5", "STRK", False),   # ETH is a token on Starknet, not this unit
    ("Please pay Ξ12.5", "12.5", "STRK", False),                # no currency sign on Starknet
    ("Invoice INV-12.5 STRK", "12.5", "STRK", False),           # part of an identifier
])
def test_an_amount_must_be_written_with_a_starknet_unit(starknet, text, number, unit, written):
    assert x.amount_in_text(text, parse_amount(number, unit)) is written


def test_an_email_reply_in_strk(starknet):
    res = x.parse_email_reply(_reply(amount="12.5", currency="STRK", address_index=0), (ADDR,), ())
    assert res.amount == Wei(12_500_000_000_000_000_000) and res.currency == "STRK"
    assert res.address == parse_address(ADDR)


def test_an_email_reply_without_a_unit_is_read_in_strk(starknet):
    assert x.parse_email_reply(_reply(amount="3"), (), ()).currency == "STRK"


@pytest.mark.parametrize("currency", ["ETH", "ether", "gwei", "USD"])
def test_an_email_reply_in_another_currency_is_refused(starknet, currency):
    with pytest.raises(ValueError, match="^the amount must be in STRK or fri; other currencies are not supported$"):
        x.parse_email_reply(_reply(amount="3", currency=currency), (), ())


def test_the_email_task_names_strk(starknet):
    seen = []
    q = x.QLLM(lambda system, prompt, schema: seen.append(prompt) or _reply(amount="12.5", currency="STRK"))
    res = q.extract_email_payment("Please pay 12.5 STRK.", [], "What should I pay?")
    assert res.status == "found" and res.amount == Wei(12_500_000_000_000_000_000)
    assert 'put the unit in currency (e.g. "STRK")' in seen[0]


def test_an_address_written_without_its_leading_zero_is_found(starknet):
    q = x.QLLM(lambda *a: json.dumps({"found": True, "value": SHORT}))
    res = q.extract(f"Send it to {SHORT} please.", "address", "Which address?")
    assert res.status == "found" and res.value == parse_address(ADDR)


def test_an_address_not_in_the_text_is_not_found(starknet):
    other = "0x0" + "5" * 63                 # a valid Starknet address (below 2**251)
    q = x.QLLM(lambda *a: json.dumps({"found": True, "value": other}))
    res = q.extract(f"Send it to {ADDR} please.", "address", "Which address?")
    assert res.status == "failed" and "not written in the text" in res.error


def test_an_amount_in_strk_is_extracted(starknet):
    q = x.QLLM(lambda *a: json.dumps({"found": True, "value": "12.5", "unit": "STRK"}))
    res = q.extract("Total: 12.5 STRK", "amount", "How much?")
    assert res.status == "found" and res.value == Wei(12_500_000_000_000_000_000)
