"""The whole agent graph on Starknet against starknet-devnet: the user's request -> planner (the starknet_wallet mode;
a scripted model where one is needed) -> verifier -> executor -> StarknetWalletAccount -> approval preview ->
approve -> the signer's password step -> mined. Same setup and skip rule as test_signer_devnet (a running devnet and
the built contract)."""
import json

from langgraph.types import Command

from core import RawSegment, Source, parse_address

from .test_signer_devnet import PASSWORD, STRK_UNIT, _strk_balance, pytestmark, starknet_chain, wallet  # noqa: F401
from .test_wiring_devnet import _eth_balance, _over, _rules


def _plan(text, amount, unit="STRK"):
    """The plan the model writes for "<verb> <amount> to bob" (the knowledge base's native-payment example)."""
    return json.dumps({"kind": "plan", "intent": {"statement": "instruction", "evidence": [text]}, "steps": [
        {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "text": "bob"}}},
        {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "text": amount}}, "unit": unit},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]})


def _graph(signer, bob, reply=None, rules=None):
    from agent import graph
    from llm import PLLM
    from policy_wallet import flow
    from starknet_wallet.agent import StarknetWalletAccount
    calls = []

    def chat(system, prompt, schema):
        calls.append((system, schema))
        if reply is None:
            raise AssertionError("this request needs no model")
        return reply
    connector = rules or _rules()
    signer.authorize_send = flow.make_send_authorizer(connector)
    account = StarknetWalletAccount.connect(signer)
    account.contacts["bob"] = parse_address(bob)
    app = graph.build_graph(planner=PLLM(chat), wallet_factory=account.fresh, connector=connector,
                            policy_wallet=signer, gmail_client=False)
    return app, {"configurable": {"thread_id": f"sn-{bob[-8:]}"}}, calls


def _approve(app, cfg, state, signer):
    preview = state["__interrupt__"][0].value
    signing = app.invoke(Command(resume={"decision": "approve", "digest": preview["digest"],
                                         "acknowledged": preview["required_acks"]}), cfg)
    info = signing["__interrupt__"][0].value
    return preview, signer.approve_and_send(info["pendingId"], info["digest"], PASSWORD)


def test_a_strk_payment_runs_through_the_graph_and_is_mined(wallet):
    signer, bob = wallet()
    text = "please pay bob 1 STRK"
    app, cfg, calls = _graph(signer, bob, _plan(text, "1 STRK"))
    before = _strk_balance(signer, bob)
    state = app.invoke({"raw_input": [RawSegment(Source.USER, text)]}, cfg)
    assert state["pllm"].kind == "plan" and state["verify"].status == "ok", (state["pllm"], state["verify"])
    system, schema = calls[0]
    assert "STRK" in system and '"STRK"' in json.dumps(schema) and "prepare_swap" not in json.dumps(schema)
    preview, result = _approve(app, cfg, state, signer)
    assert any("1 STRK" in line and "bob" in line for line in preview["summary"]), preview["summary"]
    assert result.status == "sent" and result.extra.get("mined"), result
    assert _strk_balance(signer, bob) == before + STRK_UNIT


def test_an_eth_token_payment_from_a_shortcut_is_mined(wallet):
    """'send 0.25 eth to bob' is a code-built plan (no model): the ETH token's transfer, approved and mined."""
    signer, bob = wallet(eth_limits=(STRK_UNIT // 2, STRK_UNIT))
    app, cfg, calls = _graph(signer, bob)
    before = _eth_balance(signer, bob)
    state = app.invoke({"raw_input": [RawSegment(Source.USER, "send 0.25 eth to bob")]}, cfg)
    assert not calls and state["exec"].status == "ok", state["exec"]
    _, result = _approve(app, cfg, state, signer)
    assert result.status == "sent" and result.extra.get("mined"), result
    assert _eth_balance(signer, bob) == before + STRK_UNIT // 4


def test_eth_planned_as_strk_is_refused_before_anything_is_prepared(wallet):
    """The model turns "0.5 eth" into a STRK payment: the plan is stopped, nothing reaches the signer."""
    signer, bob = wallet()
    text = "please pay bob 0.5 eth"
    app, cfg, _ = _graph(signer, bob, _plan(text, "0.5"))
    before = _strk_balance(signer, bob)
    state = app.invoke({"raw_input": [RawSegment(Source.USER, text)]}, cfg)
    assert "__interrupt__" not in state
    stopped = state["verify"].status != "ok" or state.get("exec") is not None and state["exec"].status == "error"
    assert stopped, (state["verify"], state.get("exec"))
    assert not signer._pending and _strk_balance(signer, bob) == before


def test_a_cedar_rule_stops_a_graph_payment_before_it_is_prepared(wallet):
    """The owner's rule allows 2 STRK a payment; the account would take 3. The executor's Cedar check denies it, so
    nothing is prepared (the signing-boundary check behind it: test_wiring_devnet)."""
    signer, bob = wallet()
    text = "please pay bob 3 STRK"
    app, cfg, _ = _graph(signer, bob, _plan(text, "3 STRK"), rules=_rules(_over("2")))
    before = _strk_balance(signer, bob)
    state = app.invoke({"raw_input": [RawSegment(Source.USER, text)]}, cfg)
    assert "__interrupt__" not in state and state["exec"].status == "denied", state["exec"]
    assert "2 STRK" in state["exec"].denial.reason, state["exec"].denial
    assert not signer._pending and _strk_balance(signer, bob) == before


def test_a_private_request_is_refused_on_starknet(wallet):
    signer, bob = wallet()
    app, cfg, _ = _graph(signer, bob)
    state = app.invoke({"raw_input": [RawSegment(Source.USER, "privately send 1 strk to bob")]}, cfg)
    assert state["pllm"].kind == "refuse" and "not available on Starknet Sepolia" in state["pllm"].message
    assert "__interrupt__" not in state and not signer._pending
