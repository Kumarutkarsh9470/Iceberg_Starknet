"""The planner's knowledge base (src/llm/kb/) for the one wallet mode, starknet_wallet (the IcebergAccount).

The prompt is built from the kb files listed in KB_MODULES. Checked here: every file is pinned and used, each tool the
schema admits is documented in exactly one file with all of its args (and no other tool is), every example matches the
schema and quotes the user's own words, and the repairs fix_spans and drop_redundant_steps apply to a model's plan."""

# TUNABLE PARAMETERS
OWNER = "0x00" + "0a" * 31
BOB = "0x00" + "b0" * 31

import json
import re

import jsonschema
import pytest

from core import Segment, Source, Wei, parse_address
from llm.planner import (KB_DIR, KB_HASHES, KB_MODULES, MODULE_TOOLS, PLLM, ROUTED_ONLY_MODULES, STATEMENTS,
                         WALLET_MODES, drop_redundant_steps, fix_spans, kb_hash, kb_module, modules_for,
                         plan_json_schema, system_prompt_for, tool_args)

MODE = "starknet_wallet"
API_ROW = re.compile(r"^\| `(\w+)` \|(.*)$", re.M)     # | `fn` | args | result |  inside a "### API" table


def _examples(text):
    for m in re.finditer(r"User segment 0: `([^`]*)`.*?```json\n(.*?)\n```", text, re.S):
        yield m.group(1), json.loads(m.group(2))


def _api(module):
    text = kb_module(module)
    if "### API" not in text:
        return {}
    table = text.split("### API", 1)[1].split("\n### ", 1)[0]
    return {fn: rest for fn, rest in API_ROW.findall(table) if fn != "fn"}   # skip the header row


def _spans(node):
    if isinstance(node, dict):
        if set(node) == {"span"}:
            yield node["span"]
        else:
            for v in node.values():
                yield from _spans(v)
    elif isinstance(node, list):
        for v in node:
            yield from _spans(v)


def _sp(start, end, text):
    return {"span": {"segment": 0, "start": start, "end": end, "text": text}}


def test_the_only_wallet_mode_is_the_starknet_account():
    assert WALLET_MODES == (MODE,)
    for other in ("policy_wallet", "metamask"):
        with pytest.raises(ValueError, match="wallet mode"):
            system_prompt_for(other)
        with pytest.raises(ValueError, match="wallet mode"):
            PLLM(lambda *a: "", wallet_mode=other)


def test_every_kb_file_is_pinned_and_used():
    files = {f.stem for f in KB_DIR.glob("*.md")}
    assert files == set(KB_HASHES)
    assert files == {m for d in (KB_MODULES, ROUTED_ONLY_MODULES) for mods in d.values() for m in mods}
    for name in files:
        assert kb_hash((KB_DIR / f"{name}.md").read_bytes()) == KB_HASHES[name], name
    assert KB_MODULES[MODE][0] == f"core.{MODE}"


def test_each_tool_the_schema_admits_is_documented_once_with_its_args():
    documented: dict[str, list[str]] = {}
    for module in KB_MODULES[MODE] + ROUTED_ONLY_MODULES[MODE]:
        for fn, row in _api(module).items():
            documented.setdefault(fn, []).append(module)
            for arg in tool_args(MODE).get(fn, {}):
                assert f"`{arg}`" in row, (module, fn, arg)
    assert set(documented) == set(tool_args(MODE)), set(documented) ^ set(tool_args(MODE))
    assert all(len(where) == 1 for where in documented.values()), documented


def test_module_tools_match_the_api_tables():
    used = {m for d in (KB_MODULES, ROUTED_ONLY_MODULES) for mods in d.values() for m in mods}
    assert set(MODULE_TOOLS) == used
    for module in used:
        assert set(MODULE_TOOLS[module]) == set(_api(module)), module


def test_the_schema_has_the_three_answer_kinds_and_no_protocol_forms():
    kinds = [a["properties"]["kind"].get("const") for a in plan_json_schema()["anyOf"]]
    assert kinds == ["plan", "clarify", "refuse"]
    assert plan_json_schema() == plan_json_schema(wallet_mode=MODE)
    for removed in ("prepare_swap", "get_swap_quote", "prepare_swap_allowance", '"kind":"aave"', "nft", "private"):
        assert removed not in json.dumps(plan_json_schema()), removed


def test_a_fee_question_loads_only_the_fee_file():
    assert "fees.starknet_wallet" in modules_for(MODE, ("fee_quote",))
    assert "estimate_transfer_fee" not in "\n".join(kb_module(m) for m in KB_MODULES[MODE])


def test_every_example_in_the_prompt_matches_the_schema():
    examples = list(_examples(system_prompt_for(MODE)))
    assert len(examples) >= 16
    for text, out in examples:
        jsonschema.validate(out, plan_json_schema(wallet_mode=MODE))
        for step in out.get("steps", []):
            for operand in _spans(step):
                assert set(operand) <= {"segment", "text", "nth"}, operand   # the model writes no positions
        for step in fix_spans(out, [Segment(Source.USER, text)]).get("steps", []):
            for operand in _spans(step):
                assert text[operand["start"]:operand["end"]] == operand["text"], (text, operand)


def test_every_plan_example_states_its_intent_in_the_users_own_words():
    """LLM plan step 4: each example plan carries an intent frame whose evidence is copied exactly from its request."""
    plans = [(t, o) for t, o in _examples(system_prompt_for(MODE)) if o["kind"] == "plan"]
    assert plans
    for text, out in plans:
        assert out["intent"]["statement"] in STATEMENTS, text
        assert all(e in text for e in out["intent"]["evidence"]), (text, out["intent"])


# ---------------------------------------------------------------- repairs applied to the model's plan

def _token_send(**args):
    return {"kind": "plan", "steps": [{"id": "tx", "op": "call", "fn": "prepare_send_token", "args": args}]}


def test_asset_spans_inside_an_amount_are_repaired():
    segs = [Segment(Source.USER, "send 0.001 eth to bob")]
    # miscounted offsets (seen from qwen3.5:4b), and "ETH" for the user's "eth"
    args = fix_spans(_token_send(asset=_sp(15, 18, "ETH"), amount=_sp(5, 13, "0.001")), segs)["steps"][0]["args"]
    assert args == {"asset": _sp(11, 14, "eth"), "amount": _sp(5, 10, "0.001")}


def test_a_digit_inside_another_amount_is_not_pulled_out():
    plan = _token_send(amount=_sp(0, 1, "5"))
    assert fix_spans(plan, [Segment(Source.USER, "send 0.5 eth to bob")]) == plan


def test_repeated_and_unused_steps_are_dropped():
    to = {"id": "to", "op": "contact", "name": _sp(0, 3, "bob")}
    amt = {"id": "amt", "op": "amount", "value": _sp(0, 6, "3 strk"), "unit": "STRK"}
    pay = {"id": "tx", "op": "call", "fn": "prepare_send_token", "args": {"to": {"ref": "to"}}}
    assert drop_redundant_steps({"kind": "plan", "steps": [to, amt, pay, pay, pay]})["steps"] == [to, pay]
    guard = {"id": "ok", "op": "compare", "fn": "gt", "a": {"const": 2}, "b": {"const": 1}}
    kept = [guard, {**pay, "when": {"ref": "ok"}}]
    assert drop_redundant_steps({"kind": "plan", "steps": kept})["steps"] == kept     # a `when` ref keeps it


@pytest.mark.parametrize("text, number", [("transfer 4 ETH to bob", "4"), ("pay bob 3 eth.", "3")])
def test_a_number_the_user_wrote_before_a_token_symbol_never_becomes_strk(text, number):
    """Seen from qwen3.5:4b: amount span "4" with unit STRK for "transfer 4 ETH to bob" would have sent 4 STRK.
    ETH is an ERC-20 token on Starknet: a native STRK send of the number is refused."""
    from executor import ExecContext, execute
    sent = []
    i, j = text.index(number), text.index("bob")
    ctx = ExecContext(segments=[Segment(Source.USER, text)], own_address=parse_address(OWNER),
                      contacts={"bob": parse_address(BOB)}, get_balance=lambda a: Wei(10 ** 18),
                      send_transaction=lambda to, amount: sent.append(amount) or "tx")
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": _sp(j, j + 3, "bob")},
        {"id": "amt", "op": "amount", "value": _sp(i, i + len(number), number), "unit": "STRK"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}
    result = execute(plan, ctx)
    assert result.status == "error" and "token_amount" in str(result.error) and sent == []


def test_amount_spans_in_another_case_point_at_the_users_text():
    """Seen from qwen3.5:4b (run 20261128T100535): "0.1 ETH" at wrong offsets for the user's "0.1 eth"."""
    text = "if my balance is less than 0.1 strk then pay 0.0001 strk otherwise pay 0.0002 strk to acc2"
    plan = {"kind": "plan", "steps": [
        {"id": "min", "op": "amount", "value": _sp(19, 24, "0.1 STRK"), "unit": "STRK"},
        {"id": "low", "op": "amount", "value": _sp(53, 60, "0.0001 STRK"), "unit": "STRK"}]}
    steps = fix_spans(plan, [Segment(Source.USER, text)])["steps"]
    a, b = text.index("0.1 strk"), text.index("0.0001 strk")
    assert [s["value"] for s in steps] == [_sp(a, a + 8, "0.1 strk"), _sp(b, b + 11, "0.0001 strk")]


def test_a_case_insensitive_amount_match_must_still_be_unique():
    plan = {"kind": "plan", "steps": [{"id": "a", "op": "amount", "value": _sp(0, 6, "1 STRK"), "unit": "STRK"}]}
    assert fix_spans(plan, [Segment(Source.USER, "send 1 strk now and 1 Strk later")]) == plan
