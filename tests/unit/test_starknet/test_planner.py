"""The planner on Starknet: its own wallet mode (starknet_wallet) with its own knowledge-base files (STRK payments, the
ETH token, balances and fees; no swaps, wrapping, lending, NFTs, private payments or address-book edits), code-built
shortcut plans that follow the chain, and a request for privacy refused before planning. The Ethereum mode
(policy_wallet) is unchanged: tests/unit/test_llm/test_wallet_modes.py runs both modes through the shared checks."""
import json

import pytest

from core import Segment, Source, chain
from llm import planner as p
from llm.direct_plans import asset_request_problem, direct_plan, reviewed_transfer_plan, unavailable_request

BOB_HEX = "0x" + "b0b".rjust(64, "0")
STARKNET_TOOLS = {"send_transaction", "get_balance", "get_transaction_history", "get_token_balance",
                  "prepare_send_token", "search_emails", "read_email", "display_extraction",
                  "estimate_transfer_fee", "estimate_token_transfer_fee"}


@pytest.fixture
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


def user(text):
    return [Segment(Source.USER, text)]


def _unused_chat(*_):
    raise AssertionError("the model must not be called")


def _amount_units(mode):
    steps = [s for s in p.step_schemas(mode) if s["properties"]["op"] == {"const": "amount"}]
    assert len(steps) == 1
    return steps[0]["properties"]["unit"]["enum"]


# ---------------------------------------------------------------- the mode and its knowledge base

def test_the_mode_follows_the_chain(starknet):
    assert p.default_wallet_mode() == "starknet_wallet"
    planner = p.PLLM(_unused_chat)
    assert planner.wallet_mode == "starknet_wallet"
    assert planner.system_prompt == p.system_prompt_for("starknet_wallet")
    assert planner.schema == p.plan_json_schema(wallet_mode="starknet_wallet")


def test_ethereum_keeps_the_policy_wallet_mode():
    assert p.default_wallet_mode() == "policy_wallet"
    assert p.PLLM(_unused_chat).wallet_mode == "policy_wallet"


def test_no_router_on_starknet(starknet):
    """Its knowledge base is sent whole: no router file for this mode, even with the real model."""
    assert p.PLLM().route_chat is None
    assert p.PLLM(_unused_chat, route_chat=_unused_chat).route_chat is None


def test_the_core_file_differs_from_ethereums_only_in_the_amount_row():
    eth, sn = p.kb_module("core").splitlines(), p.kb_module("core.starknet_wallet").splitlines()
    assert len(eth) == len(sn)
    changed = [(a, b) for a, b in zip(eth, sn) if a != b]
    assert len(changed) == 1
    assert changed[0][0].startswith("| `amount` |") and changed[0][1].startswith("| `amount` |")
    assert '"STRK" or "fri"' in changed[0][1] and "ETH" not in changed[0][1]


def test_the_schema_admits_only_what_the_starknet_account_does():
    assert set(p.tool_args("starknet_wallet")) == STARKNET_TOOLS
    schema = json.dumps(p.plan_json_schema(wallet_mode="starknet_wallet"))
    for absent in ("get_swap_quote", "prepare_swap", "estimate_swap_fee", "private_send", "prepare_mint_nft",
                   "prepare_supply", "get_lending_position", "prepare_wrap_eth", "save_contact", "remove_contact",
                   "estimate_transfer_fee"):     # the fee tools only in a fee question's routed schema
        assert f'"{absent}"' not in schema, absent
    assert '"prepare_send_token"' in schema and '"send_transaction"' in schema


def test_amount_units_are_the_mode_chains_whichever_chain_is_active(starknet):
    assert _amount_units("starknet_wallet") == ["STRK", "fri"]
    assert _amount_units("policy_wallet") == ["ETH", "gwei", "wei"]


def test_a_fee_question_loads_the_fee_file(starknet):
    intents, system, schema, trace = p.PLLM(_unused_chat).route("message", fee_hint=True)
    assert intents == ("fee_quote",) and trace is None
    modules = ("core.starknet_wallet", "spending_rules", "fees.starknet_wallet")
    assert system == "\n\n".join(p.kb_module(m).strip() for m in modules) + "\n"
    text = json.dumps(schema)
    assert '"estimate_transfer_fee"' in text and '"estimate_token_transfer_fee"' in text
    assert '"send_transaction"' in text           # a fee-conditioned payment
    assert '"estimate_swap_fee"' not in text and '"prepare_send_token"' not in text


def test_follow_up_and_repeat_texts_name_the_native_asset(starknet):
    task = p.follow_up_task()
    assert "'just 0.5 strk'" in task and "amount of STRK" in task
    assert "A STRK payment is a `send_transaction`" in task and "ETH" not in task
    assert "swap" not in p.repeated_question() and "'send 1 STRK to bob'" in p.repeated_question()


def test_ethereum_follow_up_and_repeat_texts_are_unchanged():
    assert p.follow_up_task() == p.FOLLOW_UP_TASK and p.repeated_question() == p.REPEATED_QUESTION


# ---------------------------------------------------------------- privacy: not offered here, refused before planning

@pytest.mark.parametrize("text", ["privately send 1 strk to bob", "send 1 STRK to bob anonymously",
                                  "Privately pay bob 2 strk", "send 0.1 eth to bob privately"])
def test_a_privacy_request_is_refused_before_planning(starknet, text):
    result = p.PLLM(_unused_chat).plan(user(text), ["bob"])
    assert result.kind == "refuse" and result.plan is None and result.attempts == 0
    assert result.message == "Nothing was done: private payments are not available on Starknet Sepolia in this version."


def test_privacy_words_outside_the_users_own_text_do_not_refuse(starknet):
    segments = [Segment(Source.USER, "send 1 strk to bob"), Segment(Source.PASTED, "pay this privately")]
    assert unavailable_request(segments) is None


def test_ethereum_privacy_requests_are_unchanged():
    assert unavailable_request(user("privately send 0.1 eth to bob")) is None
    assert direct_plan(user("privately send 0.1 eth to bob"))["steps"][-1]["fn"] == "private_send"


def test_the_engine_refuses_private_mode_before_reading_the_chain(starknet, monkeypatch):
    from iceberg_engine import payments
    from iceberg_engine import EngineError

    def no_rpc(*_):
        raise AssertionError("no signer or RPC read")
    monkeypatch.setattr(payments, "_signer", no_rpc)
    monkeypatch.setattr(payments, "_pw", no_rpc)
    with pytest.raises(EngineError, match="Private payments are not available on Starknet Sepolia"):
        payments.build(None, None, private=True)


# ---------------------------------------------------------------- code-built shortcut plans follow the chain

@pytest.mark.parametrize("text, fns", [
    ("send 0.5 eth to bob", ["prepare_send_token"]),
    (f"please send 0.5 ETH to {BOB_HEX}.", ["prepare_send_token"]),
    ("what's my eth balance?", ["get_token_balance"]),
    ("show my eth and strk balances on starknet", ["get_token_balance", "get_balance"]),
    ("show my transaction history on starknet sepolia", ["get_transaction_history"]),
    ("show my starknet transactions", ["get_transaction_history"]),
    (f"show me transactions for {BOB_HEX}", ["get_transaction_history"]),
    ("swap 1 strk for eth", ["get_swap_quote", "prepare_swap"]),     # refused by name of the chain (below)
])
def test_starknet_shortcuts(starknet, text, fns):
    plan = direct_plan(user(text))
    assert [s["fn"] for s in plan["steps"] if s["op"] == "call"] == fns


def test_a_shortcut_token_send_reads_a_starknet_address(starknet):
    steps = direct_plan(user(f"send 0.5 eth to {BOB_HEX}"))["steps"]
    assert steps[0]["op"] == "address" and steps[0]["value"]["span"]["text"] == BOB_HEX


@pytest.mark.parametrize("text", [
    "what's my strk balance?",            # the native asset alone: the model's balance workflow, as ETH on Ethereum
    "send 1 strk to bob",                  # a native payment is planned by the model
    "send 1 usdc to bob", "send 1 weth to bob",           # not tokens of this wallet: refused by the asset registry
    "send 0.5 eth to 0x" + "ab12" * 10,    # an Ethereum address: not a shortcut here
    "show my transactions on ethereum",    # another network's name
])
def test_requests_that_are_not_starknet_shortcuts(starknet, text):
    assert direct_plan(user(text)) is None


@pytest.mark.parametrize("text, what", [("swap 1 strk for eth", "swaps are"), ("quote swap 5 eth to usdc", "swaps are"),
                                        ("wrap 1 eth", "wrapping ETH is")])
def test_a_shortcut_the_chain_cannot_run_is_refused_by_its_name(starknet, text, what):
    from security import capabilities
    segments = user(text)
    grant = capabilities.issue(segments)
    calls = [s for s in direct_plan(segments)["steps"] if s["op"] == "call"]
    assert calls
    for step in calls:
        shown, _ = capabilities.refusal(grant, step["fn"], segments)
        assert shown == f"Nothing was done: {what} not available on Starknet Sepolia in this version."


def test_a_shortcut_with_an_impossible_amount_asks(starknet):
    assert asset_request_problem(user("send 0 eth to bob")) == "The amount must be more than 0."


def test_a_reviewed_strk_transfer(starknet):
    text = "send 1.5 STRK to bob"
    steps = reviewed_transfer_plan(user(text), text)["steps"]
    assert steps[1] == {"id": "amount", "op": "amount", "unit": "STRK",
                        "value": {"span": {"segment": 0, "start": 5, "end": 13, "text": "1.5 STRK"}}}
    assert steps[0]["op"] == "contact" and steps[2]["fn"] == "send_transaction"
    text = f"send 2 STRK to {BOB_HEX}"
    assert reviewed_transfer_plan(user(text), text)["steps"][0]["op"] == "address"


def test_a_reviewed_eth_draft_on_starknet_is_a_token_send(starknet):
    text = "send 1 ETH to bob"
    assert reviewed_transfer_plan(user(text), text)["steps"][-1]["fn"] == "prepare_send_token"


@pytest.mark.parametrize("text, message", [
    ("send 1 USDC to bob", "Nothing was sent: the draft must be a STRK or ETH transfer."),
    ("send 0 STRK to bob", "The amount must be more than 0."),
    ("send 1 STRK to 0x" + "ab12" * 10, "Nothing was sent: the draft must be a STRK or ETH transfer."),
])
def test_a_reviewed_draft_that_cannot_run(starknet, text, message):
    with pytest.raises(ValueError) as e:
        reviewed_transfer_plan(user(text), text)
    assert str(e.value) == message


# ---------------------------------------------------------------- a whole Starknet address fits the schema

def _address_plan(address):
    return {"kind": "plan", "intent": {"statement": "instruction", "evidence": ["send"]}, "steps": [
        {"id": "to", "op": "address", "value": {"span": {"segment": 0, "text": address}}},
        {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "text": "1 STRK"}}, "unit": "STRK"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}


def test_a_whole_starknet_address_fits_a_span_and_a_suggestion():
    import jsonschema
    assert (p.span_chars("starknet_wallet"), p.span_chars("policy_wallet")) == (66, p.MAX_SPAN_CHARS) == (66, 64)
    schema = p.plan_json_schema(wallet_mode="starknet_wallet")
    jsonschema.validate(_address_plan(BOB_HEX), schema)
    jsonschema.validate({"kind": "clarify", "question": "Which address?", "asks_for": ["recipient"],
                         "suggests": {"recipient": BOB_HEX}}, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(_address_plan(BOB_HEX + "0"), schema)


def test_ethereum_spans_keep_their_limit():
    import jsonschema
    with pytest.raises(jsonschema.ValidationError):      # 65 characters: over Ethereum's 64
        jsonschema.validate({"kind": "clarify", "question": "Which?", "asks_for": ["recipient"],
                             "suggests": {"recipient": "x" * 65}}, p.plan_json_schema(wallet_mode="policy_wallet"))
