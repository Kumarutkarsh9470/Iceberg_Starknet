"""The owner's Cedar rules on Starknet: units, the edit schema, the Rules panel's templates, the stored form and the
built-in ceiling follow the chain; Ethereum keeps its exact values."""
import pytest

from core import Wei, chain, parse_address

SN_BOB = "0x" + "b0b".rjust(64, "0")


@pytest.fixture
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


def _rule(value, contacts=None):
    from signing.conditions import make_resolver
    from signing.rules import parse_rule
    return parse_rule({"conditions": [{"field_source": "ethereum_transaction", "field": "value", "operator": "gt",
                                       "value": value}]}, "rule", make_resolver(contacts or {}))


def _amount_units(schemas):
    add = schemas["add"]["properties"]["rule"]["properties"]["conditions"]["items"]["anyOf"]
    return [c["properties"]["value"]["properties"]["unit"]["enum"] for c in add
            if c["properties"]["field"]["const"] == "value" and "enum" in c["properties"]["value"].get(
                "properties", {}).get("unit", {})]


def test_units_and_edit_schema_follow_the_chain(starknet):
    from signing.edit_schema import CHANGE_SCHEMAS, UNITS
    assert tuple(UNITS) == ("STRK", "fri") and _amount_units(CHANGE_SCHEMAS) == [["STRK", "fri"]]
    chain.set_active("ethereum-sepolia")
    assert tuple(UNITS) == ("ETH", "gwei", "wei") and _amount_units(CHANGE_SCHEMAS) == [["ETH", "gwei", "wei"]]


def test_rules_panel_offers_the_chains_units(starknet):
    from fixtures.ui import rule_templates as rt
    assert list(rt.AMOUNT_UNITS) == ["STRK", "fri"] and rt.default_unit() == "STRK"
    assert rt.max_per_tx("2", "STRK")["conditions"][0]["value"] == {"amount": "2", "unit": "STRK"}
    with pytest.raises(rt.TemplateError, match="STRK, fri"):
        rt.max_per_tx("2", "USDC")                       # no USDC limits on Starknet
    chain.set_active("ethereum-sepolia")
    assert list(rt.AMOUNT_UNITS) == ["ETH", "gwei", "wei", "USDC"] and rt.default_unit() == "ETH"


def test_a_stored_rule_reloads_on_starknet(starknet):
    """Rules are stored in base units (conditions.Cond.to_json): fri on Starknet, so they parse again there."""
    from signing.policy import PolicyEngine
    rule = _rule({"amount": "2", "unit": "STRK"})
    stored = rule.conditions[0].to_json()
    assert stored["value"] == {"amount": str(2 * 10 ** 18), "unit": "fri"}
    again = _rule(stored["value"])
    assert again == rule and again.describe() == "BLOCK a send when amount > 2 STRK"
    engine = PolicyEngine({}, (rule,), smt_enabled=False)
    assert not engine.authorize(parse_address(SN_BOB), Wei(3 * 10 ** 18), Wei(0), 0).allowed
    assert engine.authorize(parse_address(SN_BOB), Wei(10 ** 18), Wei(0), 0).allowed


def test_rule_messages_name_the_chains_units(starknet):
    from signing.conditions import PolicyError
    with pytest.raises(PolicyError, match=r"'unit': 'STRK'\|'fri'"):
        _rule("5")
    with pytest.raises(PolicyError, match="1.0000000001 STRK is finer than 0.000000001 STRK"):
        _rule({"amount": "1.0000000001", "unit": "STRK"})
    with pytest.raises(PolicyError, match="unknown unit 'ETH'"):   # ETH is a token on Starknet, not a rule unit
        _rule({"amount": "1", "unit": "ETH"})
    chain.set_active("ethereum-sepolia")
    with pytest.raises(PolicyError, match=r"'unit': 'ETH'\|'gwei'\|'wei'"):
        _rule("5")
    with pytest.raises(PolicyError, match="is not a whole number of gwei"):
        _rule({"amount": "1.0000000001", "unit": "ETH"})


def test_built_in_ceiling_names_the_native_asset(starknet):
    from signing.policy import PolicyEngine
    v = PolicyEngine({}, smt_enabled=False).authorize(parse_address(SN_BOB), Wei(1001 * 10 ** 18), Wei(0), 0)
    assert v.errors == ("send above the built-in 1000 STRK ceiling",)
    chain.set_active("ethereum-sepolia")
    v = PolicyEngine({}, smt_enabled=False).authorize(parse_address("0x" + "1" * 40), Wei(1001 * 10 ** 18), Wei(0), 0)
    assert v.errors == ("send above the built-in 1000 ETH ceiling",)
