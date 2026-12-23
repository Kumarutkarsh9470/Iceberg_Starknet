import json

import pytest

from llm.client import PLLMUnavailable
from llm.planner import Segment, Source, build_input, follow_up_input
from llm.redact import RedactingChat, redact, restore_reply

WALLET = "0x" + "ab" * 20


def _local(entities):
    calls = []

    def chat(system, user, schema):
        calls.append(user)
        return json.dumps({"entities": entities})
    chat.calls = calls
    return chat


def _input(text, contacts=("acc1", "acme", "mom", "landlord")):
    return build_input([Segment(Source.USER, text)], contacts)


def test_only_mentioned_contacts_leave_and_as_placeholders():
    out, m = redact(_input("send 0.01 eth to acc1"), _local([]))
    sent = json.loads(out)
    assert sent["contacts"] == ["[CONTACT_1]"]
    assert sent["user_segments"][0]["text"] == "send 0.01 eth to [CONTACT_1]"
    for name in ("acc1", "acme", "mom", "landlord"):
        assert name not in out
    assert m.map == {"[CONTACT_1]": "acc1"}


def test_identifiers_and_local_model_names_are_masked():
    text = f"pay Ravi Kumar from Infosys 5 usdc at {WALLET}, mail ravi@example.com or +91 98765 43210"
    local = _local([{"text": "Ravi Kumar", "type": "PERSON"}, {"text": "Infosys", "type": "ORG"},
                    {"text": "not in text", "type": "PERSON"}])
    out, m = redact(_input(text), local)
    for value in ("Ravi Kumar", "Infosys", WALLET, "ravi@example.com", "98765 43210"):
        assert value not in out
    assert "not in text" not in m.map.values()          # the local model may only point at text that is there
    assert WALLET not in local.calls[0]                  # the local model gets the rule-masked text too
    assert "[WALLET_1]" in out and "[PERSON_1]" in out and "[ORG_1]" in out


def test_reply_is_restored_inside_json_strings():
    out, m = redact(_input(f"send 1 eth to acc1 at {WALLET}"), _local([]))
    reply = json.dumps({"kind": "plan", "steps": [{"to": "[CONTACT_1]", "span": "to [CONTACT_1] at [WALLET_1]"}]})
    back = json.loads(restore_reply(reply, m))
    assert back["steps"][0] == {"to": "acc1", "span": f"to acc1 at {WALLET}"}


def test_follow_up_and_feedback_tail_are_masked_with_the_same_map():
    msg = build_input([Segment(Source.USER, "send eth to mom"), Segment(Source.USER, "0.02")], ["mom", "acc1"])
    prompt = follow_up_input(msg, [(1, "How much should go to mom?")],
                             {"kind": "plan", "steps": [{"to": "mom"}]}) + "\n\nChecker: 'mom' has no amount."
    out, m = redact(prompt, _local([]))
    sent = json.JSONDecoder().raw_decode(out)[0]
    assert sent["follow_up"]["task"] == json.JSONDecoder().raw_decode(prompt)[0]["follow_up"]["task"]  # untouched
    rest = out.replace(json.dumps(sent["follow_up"]["task"], ensure_ascii=False), "")
    assert "mom" not in rest.lower() and "acc1" not in rest     # acc1 is not mentioned: not even its placeholder
    assert m.map == {"[CONTACT_1]": "mom"} and rest.count("[CONTACT_1]") >= 5


@pytest.mark.parametrize("reply", ["not json", '{"entities": "x"}', '{"other": []}'])
def test_bad_local_answer_sends_nothing(reply):
    remote = []
    chat = RedactingChat(lambda *a: remote.append(a) or "{}", lambda *a: reply)
    with pytest.raises(PLLMUnavailable):
        chat("sys", _input("pay Ravi 5 usdc"), {})
    assert remote == [] and chat.sent == []


def test_local_model_down_sends_nothing():
    def down(*a):
        raise PLLMUnavailable("ollama not reachable")
    remote = []
    chat = RedactingChat(lambda *a: remote.append(a) or "{}", down)
    with pytest.raises(PLLMUnavailable):
        chat("sys", _input("pay Ravi 5 usdc"), {})
    assert remote == []


def test_non_json_input_is_refused():
    with pytest.raises(PLLMUnavailable):
        redact("plain text", _local([]))


def test_redacting_chat_records_what_left_and_restores():
    seen = []

    def remote(system, prompt, schema):
        seen.append(prompt)
        return '{"kind":"plan","steps":[{"to":"[CONTACT_1]"}]}'
    chat = RedactingChat(remote, _local([]))
    reply = chat("sys", _input("send 1 eth to acme"), {})
    assert json.loads(reply)["steps"][0]["to"] == "acme"
    assert chat.sent[0]["prompt"] == seen[0] and "acme" not in seen[0]


def test_the_remote_model_is_told_what_placeholders_are_only_when_there_are_some():
    from llm.redact import PLACEHOLDER_NOTE
    systems = []

    def remote(system, prompt, schema):
        systems.append(system)
        return "{}"
    chat = RedactingChat(remote, _local([]))
    chat("sys", _input("send 1 eth to acme"), {})
    chat("sys", _input("what is my balance"), {})
    assert systems == ["sys" + PLACEHOLDER_NOTE, "sys"]
    assert "[CONTACT_1]" in PLACEHOLDER_NOTE and "acme" not in PLACEHOLDER_NOTE


def test_a_name_restores_as_the_user_typed_it_not_as_the_book_spells_it():
    # the span check compares quoted text with the user's text as typed: "Bob" must come back as "Bob"
    out, m = redact(_input("Transfer 15 USDC to Bob, then 1 USDC to bob", contacts=("bob",)), _local([]))
    sent = json.loads(out)
    text = sent["user_segments"][0]["text"]
    assert "bob" not in text.casefold().replace("[contact_", "")
    big, small = (ph for ph in sorted(m.map) if ph.startswith("[CONTACT_") and m.map[ph] in ("Bob", "bob") and ph in text)
    assert {m.map[big], m.map[small]} == {"Bob", "bob"}
    assert sorted(sent["contacts"]) == sorted([big, small])   # only placeholders the input uses are listed
    reply = json.dumps({"steps": [{"name": {"span": {"text": ph}}} for ph in (big, small)]})
    names = [s["name"]["span"]["text"] for s in json.loads(restore_reply(reply, m))["steps"]]
    assert sorted(names) == ["Bob", "bob"]
