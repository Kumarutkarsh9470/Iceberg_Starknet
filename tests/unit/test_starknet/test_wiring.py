"""Engine wiring on Starknet, without a node: the Cedar chain id, the rules at the signing boundary and in the executor,
the wallet account's refusals, the history readers and the conversation layer's network table. Ethereum is checked
alongside where the change touches a shared path (same text, same ids)."""
import ast
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import Wei, chain, parse_address
from signing.contract_actions import CHAIN_ID

SN = chain.CHAINS["starknet-sepolia"]
BOB = "0x" + "b0b".rjust(64, "0")
EVE = "0x" + "e7e".rjust(64, "0")
STRK = 10 ** 18


@pytest.fixture
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


def _module(*rules, contacts=None):
    from signing import PolicyEngine, TransactionSecurityModule
    from signing.conditions import make_resolver
    from signing.rules import parse_rule
    contacts = contacts or {"bob": parse_address(BOB)}
    parsed = tuple(parse_rule({"conditions": list(r)}, "rule", make_resolver(contacts)) for r in rules)
    return TransactionSecurityModule(PolicyEngine(contacts, parsed, smt_enabled=False))


OVER_2 = ({"field_source": "ethereum_transaction", "field": "value", "operator": "gt",
           "value": {"amount": "2", "unit": "STRK"}},)
TO_EVE = ({"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": {"address": EVE}},)


# ---- the chain id the rules know a network by

def test_rules_default_to_the_active_chain(starknet):
    from signing import PolicyEngine
    assert PolicyEngine({}).chain_id == SN.cedar_chain_id == 6002840164581265228
    chain.set_active("ethereum-sepolia")
    assert PolicyEngine({}).chain_id == CHAIN_ID == 11155111
    assert PolicyEngine({}, chain_id=5).chain_id == 5


def test_signer_hook_maps_the_network_chain_id(starknet):
    from starknet_wallet.signer import StarknetSessionSigner
    from policy_wallet.signer import SessionSigner
    s = object.__new__(StarknetSessionSigner)
    s.spec, s.policy = SN, SimpleNamespace(chain_id=0x534E5F5345504F4C4941)
    entry = SimpleNamespace(tx={"chainId": 0x534E5F5345504F4C4941})
    assert s._rules_chain_id(entry) == SN.cedar_chain_id
    assert s._rules_chain_id(SimpleNamespace(tx={"chainId": 0x534E5F4D41494E})) == -1   # SN_MAIN: refused
    assert SessionSigner._rules_chain_id(object.__new__(SessionSigner), SimpleNamespace(tx={"chainId": 11155111})) == 11155111


def test_fee_readback_names_the_native_asset():
    from policy_wallet.signer import FeeCondition
    c = FeeCondition("0x" + "2" * 40, 10 ** 16, 20_000_000, 10, "lt", True)
    assert c.readback(19_999_999) == "Primary transfer fee 0.000000000019999999 ETH < 0.00000000002 ETH is true."
    assert c.readback(19_999_999, "STRK") == "Primary transfer fee 0.000000000019999999 STRK < 0.00000000002 STRK is true."


def test_signer_side_modules_import_no_other_iceberg_package():
    """policy_wallet.config's design rule: config, keystore, abi, rpc, signer_policy, note and signer import no other
    Iceberg package except approval.models (the Starknet signer passes its native symbol in instead). Single-file
    modules at the top (at_rest, app_paths) are not packages."""
    import policy_wallet
    root = Path(policy_wallet.__file__).parent
    packages = {p.name for p in root.parent.iterdir() if p.is_dir() and (p / "__init__.py").exists()} - {"policy_wallet"}
    for name in ("config", "keystore", "abi", "rpc", "signer_policy", "note", "signer"):
        for node in ast.walk(ast.parse((root / f"{name}.py").read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules = [node.module]
            elif isinstance(node, ast.Import):
                modules = [a.name for a in node.names]
            else:
                continue
            for module in modules:
                assert module.split(".")[0] not in packages or module == "approval.models", (name, module)


# ---- Cedar at the signing boundary (policy_wallet.flow) and the token recipient check

def test_token_recipient_check_uses_recipient_rules_only(starknet):
    from signing.conditions import PolicyRefusal
    m = _module(OVER_2, TO_EVE)
    assert m.check_token_recipient(parse_address(BOB))[0].allowed          # the amount rule sees no STRK moving
    v, why = m.check_token_recipient(parse_address(EVE))
    assert not v.allowed and why
    with pytest.raises(PolicyRefusal, match="spending rules are set for chain"):
        m.check_token_recipient(parse_address(BOB), chain_id=CHAIN_ID)


def _prepared(call):
    return SimpleNamespace(payload={"call": call})


def test_signing_boundary_checks_strk_amounts_and_token_recipients(starknet):
    from policy_wallet import flow
    m = _module(OVER_2, TO_EVE)
    authorize = flow.make_authorizer(lambda: m)
    cid = SN.cedar_chain_id
    assert authorize("send", BOB, 1 * STRK, cid, _prepared({})) is None
    assert authorize("send", BOB, 3 * STRK, cid, _prepared({}))                       # over the 2 STRK rule
    eth = {"symbol": "ETH", "to": BOB, "amount": str(5 * STRK)}
    assert authorize("token", BOB, 0, cid, _prepared(eth)) is None                     # amount: the account's limits
    assert authorize("token", EVE, 0, cid, _prepared({**eth, "to": EVE}))              # a blocked recipient
    assert "set for chain" in authorize("send", BOB, STRK, -1, _prepared({}))          # another network


def test_ethereum_signing_boundary_is_unchanged():
    from policy_wallet import flow
    from signing import PolicyEngine, TransactionSecurityModule
    m = TransactionSecurityModule(PolicyEngine({}, smt_enabled=False))
    authorize = flow.make_authorizer(lambda: m)
    assert authorize("send", "0x" + "2" * 40, 10 ** 16, CHAIN_ID, _prepared({})) is None
    assert "no limits for DAI" in authorize("token", None, 0, CHAIN_ID,
                                            _prepared({"symbol": "DAI", "to": "0x" + "2" * 40, "amount": "1"}))


# ---- the executor's asset tools (executor.node) and the Starknet wallet account

class _FakeSigner:
    def __init__(self):
        self.prepared = []

    def status(self):
        return {"wallet": "0x" + "a".rjust(64, "0"), "chain_id": SN.cedar_chain_id, "per_tx_eth": "5", "daily_eth": "12",
                "remaining_today_eth": "12", "frozen_offchain": False, "frozen_onchain": False, "balance_eth": "20"}

    def prepare_send_token(self, symbol, to, amount, name=None):
        self.prepared.append((symbol, to, amount, name))
        return SimpleNamespace(payload={"pendingId": f"sn-{len(self.prepared)}"})

    def estimate_token_transfer_fee(self, symbol, to, amount):
        return 3 * 10 ** 15


def _account():
    from starknet_wallet.agent import StarknetWalletAccount
    signer = _FakeSigner()
    account = StarknetWalletAccount.connect(signer)
    account.contacts["bob"] = parse_address(BOB)
    return account, signer


def test_starknet_account_refuses_what_this_version_does_not_offer(starknet):
    account, _ = _account()
    assert account.chain_id == SN.cedar_chain_id and account.native_asset() == ("STRK", 18)
    assert type(account.fresh()) is type(account)
    for name in ("private_send", "prepare_swap", "get_swap_quote", "prepare_wrap_eth", "prepare_mint_nft",
                 "get_lending_position"):
        with pytest.raises(ValueError, match="not available on Starknet Sepolia"):
            (account.action if name == "private_send" else account.asset_action)(name, {})
    with pytest.raises(ValueError, match="not available on Starknet Sepolia"):
        account.lend_amount("ETH", "1")
    with pytest.raises(ValueError, match="STRK is this network's own asset"):
        account.asset_action("prepare_send_token", {"asset": "STRK", "amount": "1", "to": BOB})
    assert account.action("get_wallet_limits", {}).startswith("Wallet limits: 5 STRK per payment; 12 STRK per day")


def test_starknet_account_prepares_a_token_send_in_base_units(starknet):
    account, signer = _account()
    account.asset_action("prepare_send_token", {"asset": "eth", "amount": "0.25 ETH", "to": parse_address(BOB)})
    assert signer.prepared == [("ETH", BOB, 25 * 10 ** 16, "bob")]
    assert account.asset_action("estimate_token_transfer_fee", {"asset": "ETH", "amount": "1", "to": BOB}) == "0.003 STRK"
    with pytest.raises(ValueError, match="Nothing was done"):
        account.asset_action("estimate_token_transfer_fee", {"asset": "USDC", "amount": "1", "to": BOB})


def test_executor_checks_a_starknet_token_send_against_the_recipient_rules(starknet):
    from bridge import CedarConnector
    from executor.node import policy_wallet_asset
    account, signer = _account()
    act = policy_wallet_asset(CedarConnector(_module(OVER_2, TO_EVE)), account)
    act("prepare_send_token", {"asset": "ETH", "amount": "5", "to": BOB})          # 5 ETH: no STRK amount rule applies
    assert signer.prepared[-1][:3] == ("ETH", BOB, 5 * STRK)
    with pytest.raises(ValueError):
        act("prepare_send_token", {"asset": "ETH", "amount": "1", "to": EVE})
    with pytest.raises(ValueError, match="Nothing was sent"):
        act("prepare_send_token", {"asset": "USDC", "amount": "1", "to": BOB})
    with pytest.raises(ValueError, match="not available on Starknet Sepolia"):
        act("prepare_swap", {"quote": None})
    assert len(signer.prepared) == 1


def test_inline_review_sees_the_starknet_token_send(starknet):
    from executor import tools
    seen = []
    ex = SimpleNamespace(ctx=SimpleNamespace(validate_send=lambda ex, sid, to, amount, token: seen.append(
        (to, amount, token))))
    tools._review_token_send(ex, "s1", {"asset": "ETH", "amount": "0.5 ETH", "to": BOB})
    to, amount, token = seen[0]
    assert to == parse_address(BOB) and amount == Wei(5 * 10 ** 17)
    assert token == {"symbol": "ETH", "units": 5 * 10 ** 17, "decimals": 18, "amount": "0.5",
                     "contract": "0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7"}
    tools._review_token_send(ex, "s2", {"asset": "STRK", "amount": "1", "to": BOB})    # native: a plain payment
    tools._review_token_send(ex, "s3", {"asset": "ETH", "amount": "five", "to": BOB})  # left to the wallet
    assert len(seen) == 1


# ---- history, network table, units

def _audit(tmp_path, kind="send", **fields):
    lines = [{"event": "prepared", "pendingId": "p1", "kind": kind, **fields},
             {"event": "sent", "pendingId": "p1", "kind": kind, "sentTx": "0xabc", "ts": 1}]
    path = tmp_path / "audit.jsonl"
    path.write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
    return path


def test_history_names_the_native_asset(tmp_path):
    from policy_wallet.history import activity, sent_payments
    path = _audit(tmp_path, to=BOB, valueWei=str(3 * STRK))
    assert sent_payments(path)[0]["asset"] == "ETH" and activity(path)[0]["amount"] == "3 ETH"
    assert sent_payments(path, "STRK", 18)[0] | {"contact_id": None} == {
        "tx": "0xabc", "to": BOB, "contact_id": None, "asset": "STRK", "amount": "3", "confirmed_at": 1,
        "authorised": True}
    assert activity(path, "STRK")[0]["amount"] == "3 STRK"
    token = _audit(tmp_path, kind="token", to=BOB, asset="ETH", amount=str(10 ** 17), decimals=18)
    assert activity(token, "STRK")[0]["amount"] == "0.1 ETH"


def test_network_table_has_starknet(starknet):
    from agent import clarification
    from starknet_wallet import tokens
    net = clarification.NETWORKS[SN.cedar_chain_id]
    assert net.label == "Starknet Sepolia" and net.actions == frozenset({"transfer"})
    strk, eth = net.assets
    assert (strk.symbol, strk.address, eth.symbol, int(eth.address, 16)) == ("STRK", None, "ETH", tokens.ETH.address)
    assert net.resolve("ether") == eth
    assert clarification.NETWORKS[CHAIN_ID].label == "Sepolia"


def test_answer_units_follow_the_chain(starknet):
    from agent.answer_merge import units_for
    assert units_for((None,)) == ("STRK", "ETH", "ether", "fri")
    assert units_for((CHAIN_ID,))[:3] == ("ETH", "ether", "ethereum")       # a scope naming Sepolia keeps its table
    chain.set_active("ethereum-sepolia")
    assert units_for((None,))[:3] == ("ETH", "ether", "ethereum") and units_for((None,))[-2:] == ("gwei", "wei")
    assert units_for((999,)) == ("ETH", "gwei", "wei")


# ---- the engine picks the Starknet classes and needs an RPC URL

def test_engine_wires_starknet_classes(starknet, monkeypatch):
    from iceberg_engine import payments
    from starknet_wallet.agent import StarknetWalletAccount
    from starknet_wallet.rpc import StarknetRpc
    from starknet_wallet.signer import StarknetSessionSigner
    _, account, rpc, _, signer, _ = payments._pw()
    assert (rpc, signer, account) == (StarknetRpc, StarknetSessionSigner, StarknetWalletAccount)
    config = SimpleNamespace(saved_rpc_url=lambda: None, rpc_url=lambda: "https://ethereum.example")
    monkeypatch.delenv("POLICY_WALLET_RPC_URL", raising=False)
    assert payments._rpc_url(config) == ""                       # no Ethereum default provider on Starknet
    monkeypatch.setenv("POLICY_WALLET_RPC_URL", "http://127.0.0.1:5050/rpc")
    assert payments._rpc_url(config) == "http://127.0.0.1:5050/rpc"
    chain.set_active("ethereum-sepolia")
    assert payments._rpc_url(config) == "https://ethereum.example"


def test_the_wallet_comes_back_as_its_own_class_after_the_approval_pause(starknet):
    """The run's wallet is checkpointed at `approve`; the Starknet wallet class must be restored as itself (it came
    back as a plain dict, so the run record built after the approval could not read it), and Ethereum's as before."""
    from agent.graph import _STATE_MODULES
    from policy_wallet.agent import PolicyWalletAccount
    from policy_wallet.flow import attach_policy_wallet
    from starknet_wallet.agent import StarknetWalletAccount

    class Graph:   # attach_policy_wallet only adds nodes and edges here
        def __getattr__(self, name):
            return lambda *a, **k: None

    saver = attach_policy_wallet(Graph(), None, SimpleNamespace(), _STATE_MODULES)
    for cls, address in ((StarknetWalletAccount, BOB), (PolicyWalletAccount, "0x" + "1" * 40)):
        wallet = cls(own_address=parse_address(address), chain_id=7, status={"daily_eth": "2"})
        back = saver.serde.loads_typed(saver.serde.dumps_typed({"wallet": wallet}))["wallet"]
        assert type(back) is cls and back.chain_id == 7 and back.status == {"daily_eth": "2"}
