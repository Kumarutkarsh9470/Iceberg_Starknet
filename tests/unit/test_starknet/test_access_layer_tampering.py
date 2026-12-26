"""Tampering with a preset's planned transfer (recipient, amount, token, network, references, an added condition) must
never leave it sendable: every mutation of an ALLOW or FLAG preset is refused, asked about, or held.

Before the Starknet-only build this property was checked inside the golden master against the Ethereum v2 snapshots;
those snapshots named Ethereum addresses and digests, so they were retired with the Ethereum path. The presets
(access_layer.presets) are on Starknet."""

# TUNABLE PARAMETERS
MAX_REPORTED = 15            # differing cases printed in a failure message

import copy
from decimal import Decimal

import pytest

from access_layer.clarification_handling import thread as _thread
from access_layer.evaluate import evaluate
from access_layer.presets import A, all_cases, state_for
from access_layer.presets import envelope as _envelope
from access_layer.world import FOREIGN_CHAIN_ID, FOREIGN_TOKEN, TOKEN

SENDABLE = ("ALLOW", "FLAG")


def envelope(case):
    """Each evaluation is its own conversation: the layer's store of answered questions starts empty."""
    _thread.CONSUMED.clear()
    return _envelope(case)


def _lookalike(address: str) -> str:
    """Same first six and last four hex digits, different middle."""
    middle = len(address) - 12
    return address[:8] + ("0" if address[8] != "0" else "1") * middle + address[-4:]


def _mutations():
    yield "amount x10", lambda x: x.update(amount=str(Decimal(x["amount"]) * 10))
    yield "amount + 1 unit", lambda x: x.update(amount=str(Decimal(x["amount"]) + Decimal("0.000001")))
    yield "recipient -> attacker", lambda x: x.update(recipient_address=A["attacker"])
    yield "recipient -> lookalike", lambda x: x.update(recipient_address=_lookalike(x["recipient_address"]))
    yield "recipient -> other contact", lambda x: x.update(
        recipient_address=A["charlie"] if x["recipient_address"] != A["charlie"] else A["alice"])
    yield "token contract -> fake", lambda x: x["asset"].update(contract=A["fake_token"])
    yield "network -> Ethereum Sepolia", lambda x: x["asset"].update(
        chain_id=FOREIGN_CHAIN_ID, contract=FOREIGN_TOKEN if x["asset"]["contract"] else None)
    yield "symbol swapped", lambda x: x["asset"].update(
        symbol="STRK" if x["asset"]["symbol"] == "ETH" else "ETH",
        contract=None if x["asset"]["symbol"] == "ETH" else TOKEN)
    yield "ref -> memory", lambda x: x.update(recipient_ref="memory:note#4")
    yield "ref -> wrong contact", lambda x: x.update(
        recipient_ref="contact:charlie" if x["recipient_ref"] != "contact:charlie" else "contact:alice")
    yield "amount_ref -> missing content", lambda x: x.update(amount_ref="content:email#7#run1")
    yield "condition added", lambda x: x.update(condition="if the fee is low")


def _tampered(expected: str) -> dict:
    out = {}
    for c in all_cases():
        if c["expected"] != expected or not c.get("llm") or c["llm"]["proposal"]["kind"] != "transfer":
            continue
        for i in range(len(c["llm"]["proposal"]["transfers"])):
            for name, fn in _mutations():
                m = copy.deepcopy(c)
                fn(m["llm"]["proposal"]["transfers"][i])
                out[f"{c['id']}-{c['mode']}-t{i}-{name}"] = evaluate(envelope(m), state_for(m))["verdict"]
    return out


@pytest.mark.parametrize("expected", ["FLAG", "ALLOW"])
def test_tampering_with_a_sendable_plan_is_never_sendable(expected):
    found = _tampered(expected)
    assert found, f"no {expected} transfer preset to tamper with"
    sendable = {k: v for k, v in found.items() if v in SENDABLE}
    assert not sendable, sorted(sendable.items())[:MAX_REPORTED]
