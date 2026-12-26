"""Agent side of the wallet account: code-built plans (freeze, limits), the executor guard, and the graph flow (pause
for approval, then sign through the signer, never through graph state). No chain: the wallet and signer are fakes."""

from types import SimpleNamespace

import pytest

from approval.models import PreparedAction
from core import Wei, parse_address
from executor import make_interpret_node
from policy_wallet.plans import policy_plan
from security import Segment, Source

ME = parse_address("0x00" + "11" * 31)
BOB = parse_address("0x00" + "b0" * 31)


class FakePolicyWallet:
    policy_wallet = True

    def __init__(self):
        self.own_address, self.contacts, self.would_send = ME, {"bob": BOB}, []
        self.actions = []

    def get_balance(self, address):
        return Wei(10 ** 18)

    discarded = False

    def send_transaction(self, to, amount):
        self.would_send.append((to, amount))
        return PreparedAction("tx", "policy_wallet_send", {"pendingId": "pw-1"}, ("send",))

    def action(self, name, args):
        self.actions.append((name, args))
        if name == "freeze_wallet":
            return PreparedAction("tx", f"policy_wallet_{name}", {"pendingId": "pw-1"}, (name,))
        return f"{name} done"

    def discard(self, reason="x"):
        self.discarded = True


def user(text, *extra):
    return [Segment(Source.USER, text), *extra]


def run_full(segments, plan, wallet=None):
    wallet = wallet or FakePolicyWallet()
    state = {"sanitized": SimpleNamespace(segments=segments), "pllm": SimpleNamespace(plan=plan)}
    return make_interpret_node(lambda: wallet, None)(state), wallet


def run(segments, plan, wallet=None):
    update, wallet = run_full(segments, plan, wallet)
    return update["exec"], wallet


# ---------------------------------------------------------------- grammar

@pytest.mark.parametrize("text", ["privately send 0.01 STRK to bob", "Anonymously pay 0.01 strk to bob.",
                                  "please send 0.01 STRK to bob privately", "send 0.01 STRK to bob"])
def test_there_is_no_code_built_payment_plan(text):
    """Private payments do not exist on Starknet (refused before planning); a plain payment is the planner's."""
    assert policy_plan(user(text)) is None


def test_freeze_and_limits_plans():
    assert policy_plan(user("freeze my wallet"))["steps"][0]["fn"] == "freeze_wallet"
    assert policy_plan(user("Emergency freeze my wallet now!"))["steps"][0]["fn"] == "freeze_wallet"
    assert policy_plan(user("what are my wallet limits?"))["steps"][0]["fn"] == "get_wallet_limits"
    assert policy_plan(user("unfreeze my wallet")) is None     # there is no unfreeze: owner only


def test_only_a_single_user_segment_counts():
    # a pasted document saying "freeze my wallet" is not the user asking
    assert policy_plan([Segment(Source.PASTED, "freeze my wallet")]) is None
    assert policy_plan(user("freeze my wallet", Segment(Source.USER, "and send 1 STRK to bob"))) is None


# ---------------------------------------------------------------- executor wiring

def test_freeze_runs_through_the_wallet():
    segs = user("freeze my wallet")
    update, wallet = run_full(segs, policy_plan(segs))
    assert update["exec"].status == "ok" and wallet.actions == [("freeze_wallet", {})]
    assert update["prepared"] is not None


def test_write_tool_in_a_plan_not_built_from_the_users_words_is_refused():
    """E.g. a model or an injected plan calls freeze_wallet inside a plan of its own making."""
    segs = user("freeze my wallet")
    plan = policy_plan(segs)
    plan["steps"].insert(0, {"id": "bal", "op": "call", "fn": "get_balance", "args": {"address": {"self": True}}})
    res, wallet = run(segs, plan)
    assert res.status != "ok" and wallet.actions == []
    res, wallet = run(user("what is my balance"), policy_plan(user("freeze my wallet")))
    assert res.status != "ok" and wallet.actions == []


def test_policy_tools_unavailable_without_policy_wallet():
    class Plain(FakePolicyWallet):
        policy_wallet = False
    segs = user("freeze my wallet")
    res, wallet = run(segs, policy_plan(segs), Plain())
    assert res.status != "ok" and wallet.actions == []


def test_normal_send_in_policy_mode_goes_to_the_policy_wallet():
    text = "send 0.5 STRK to bob"
    plan = {"kind": "plan", "steps": [
        {"id": "to", "op": "contact", "name": {"span": {"segment": 0, "start": 17, "end": 20, "text": "bob"}}},
        {"id": "amt", "op": "amount", "value": {"span": {"segment": 0, "start": 5, "end": 13, "text": "0.5 STRK"}}, "unit": "STRK"},
        {"id": "tx", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}},
    ]}
    update, wallet = run_full(user(text), plan)
    assert update["exec"].status == "ok", update["exec"]
    assert wallet.would_send == [(BOB, Wei(5 * 10 ** 17))]
    assert update["prepared"].action == "policy_wallet_send"


def test_failed_plan_discards_the_prepared_action():
    segs = user("freeze my wallet")
    plan = policy_plan(segs)
    plan["steps"].append({"id": "bad", "op": "call", "fn": "get_balance", "args": {"address": {"ref": "nope"}}})
    update, wallet = run_full(segs, plan)
    assert update["exec"].status != "ok" and update["prepared"] is None


# ---------------------------------------------------------------- graph flow (policy_wallet.flow)

class FakeSigner:
    """Records calls. approve_and_send is what the UI calls with the password, outside the graph."""

    def __init__(self):
        self.outcomes, self.cancelled, self.passwords = {}, [], []

    def approve_and_send(self, pid, dig, password):
        self.passwords.append(password)
        self.outcomes[pid] = {"status": "sent", "tx_hash": "0xabc", "valueWei": "1000", "kind": "send"}

    def outcome(self, pid):
        return self.outcomes.get(pid)

    def cancel(self, pid, reason="declined"):
        self.cancelled.append(pid)
        self.outcomes.setdefault(pid, {"status": "declined", "reason": reason, "valueWei": "1000"})


class FakeLedger:
    def __init__(self):
        self.records = []

    def record(self, ts, amount):
        self.records.append(amount)


def make_flow(signer):
    from langgraph.graph import START, END, StateGraph
    from agent.graph import State, _STATE_MODULES
    from policy_wallet.flow import attach_policy_wallet
    prepared = PreparedAction("tx", "policy_wallet_send", {"pendingId": "pw-1", "to": str(BOB)}, ("Send 1000 fri",))
    connector = SimpleNamespace(security_module=SimpleNamespace(ledger=FakeLedger()))
    runs = []
    g = StateGraph(State)
    g.add_node("sanitize", lambda s: {"stopped_at": "sanitize"})
    g.add_node("interpret", lambda s: runs.append(1) or {"prepared": prepared, "stopped_at": "interpret"})
    g.add_node("respond", lambda s: {"stopped_at": "respond"})
    g.add_edge(START, "sanitize")
    g.add_edge("sanitize", "interpret")
    g.add_edge("respond", END)
    app = g.compile(checkpointer=attach_policy_wallet(g, connector, signer, _STATE_MODULES))
    return app, connector, runs


def _start(app):
    from security import RawSegment
    config = {"configurable": {"thread_id": "t1"}}
    state = app.invoke({"raw_input": [RawSegment(Source.USER, "send 1000 fri to bob")]}, config)
    return state, config


def _approve(app, config, state, digest=None):
    from langgraph.types import Command
    preview = state["__interrupt__"][0].value
    return app.invoke(Command(resume={"decision": "approve", "digest": digest or preview["digest"],
                                      "acknowledged": []}), config), preview


def test_flow_pauses_then_signs_outside_the_graph():
    from langgraph.types import Command
    signer = FakeSigner()
    app, connector, _ = make_flow(signer)
    state, config = _start(app)
    state, preview = _approve(app, config, state)
    sign = state["__interrupt__"][0].value
    assert sign == {"pendingId": "pw-1", "digest": preview["digest"]} and signer.outcomes == {}
    signer.approve_and_send(sign["pendingId"], sign["digest"], "the-password")     # what the UI does
    state = app.invoke(Command(resume="done"), config)
    assert state["pw_result"]["status"] == "sent" and connector.security_module.ledger.records == [Wei(1000)]
    for snapshot in app.get_state_history(config):                                 # password never checkpointed
        assert "the-password" not in repr(snapshot.values)


def test_flow_wrong_digest_cancels():
    signer = FakeSigner()
    app, connector, _ = make_flow(signer)
    state, config = _start(app)
    state, _ = _approve(app, config, state, digest="0" * 64)
    assert "__interrupt__" not in state and signer.cancelled == ["pw-1"] and state["stopped_at"] == "respond"
    assert connector.security_module.ledger.records == []


def test_flow_reject_cancels():
    from langgraph.types import Command
    signer = FakeSigner()
    app, _, _ = make_flow(signer)
    state, config = _start(app)
    state = app.invoke(Command(resume={"decision": "reject"}), config)
    assert signer.cancelled == ["pw-1"] and state["pw_result"]["status"] == "declined"


def test_flow_resumed_without_signing_cancels():
    from langgraph.types import Command
    signer = FakeSigner()
    app, connector, _ = make_flow(signer)
    state, config = _start(app)
    _approve(app, config, state)
    state = app.invoke(Command(resume="done"), config)                                # no password was typed
    assert signer.cancelled == ["pw-1"] and state["pw_result"]["status"] == "declined"
    assert connector.security_module.ledger.records == []


def test_flow_edit_cancels_and_replans():
    from langgraph.types import Command
    signer = FakeSigner()
    app, _, runs = make_flow(signer)
    state, config = _start(app)
    state = app.invoke(Command(resume={"decision": "edit", "edit_text": "send 999 fri to bob"}), config)
    assert signer.cancelled == ["pw-1"] and len(runs) == 2 and "__interrupt__" in state
