"""P0-3: one signing-time authorizer for every kind the session signer prepares, and a policy version in every
prepared payload (limits, wallet, rules, contacts) that refuses an approval once any of them changed."""

# TUNABLE PARAMETERS
TO = "0x" + "11" * 20
ROUTER = "0x" + "22" * 20
POOL = "0x" + "33" * 20
VAULT = "0x" + "44" * 20
OWNER = "0x" + "55" * 20
WALLET = "0x" + "66" * 20
SENDER = "0x" + "77" * 20
ETH = 10 ** 18

from threading import RLock
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core import Wei, parse_address
from fixtures.ui import rule_templates as rt
from policy_wallet.flow import make_authorizer, rules_fingerprint
from policy_wallet.signer import SessionSigner
from policy_wallet.signer_policy import SignerPolicy
from signing import PolicyEngine, TransactionSecurityModule
from signing.ledger import Ledger


def _module(*rules, contacts=None):
    sm = TransactionSecurityModule(PolicyEngine(contacts or {}), ledger=Ledger(), usdc_ledger=Ledger(),
                                   nft_ledger=Ledger())
    for r in rules:
        sm.engine.commit(sm.engine.propose(rt.add_edit(r)))
    return sm


def _prepared(**call):
    return SimpleNamespace(payload={"call": call})


@pytest.fixture
def capped():
    """0.1 ETH and 10 USDC per payment."""
    sm = _module(rt.max_per_tx("0.1", "ETH"), rt.max_per_tx("10", "USDC"))
    return sm, make_authorizer(lambda: sm), sm.engine.chain_id


def test_send_and_private_are_eth_payments(capped):
    sm, auth, chain = capped
    assert auth("send", TO, ETH // 10, chain, _prepared()) is None
    assert "spending rule" in auth("send", TO, ETH // 5, chain, _prepared())
    ok = _prepared(function="depositToVault", vault=VAULT, amountWei=str(ETH // 10))
    big = _prepared(function="depositToVault", vault=VAULT, amountWei=str(ETH // 5))
    assert auth("private", None, ETH // 10, chain, ok) is None
    assert "spending rule" in auth("private", None, ETH // 5, chain, big)


def test_token_sends_use_their_asset_limits(capped):
    sm, auth, chain = capped
    usdc = lambda units: _prepared(function="transferToken", symbol="USDC", to=TO, amount=str(units))
    assert auth("token", TO, 0, chain, usdc(10_000_000)) is None
    assert "spending rule" in auth("token", TO, 0, chain, usdc(10_000_001))
    weth = _prepared(function="transferToken", symbol="WETH", to=TO, amount=str(ETH // 5))
    assert "spending rule" in auth("token", TO, 0, chain, weth)
    dai = _prepared(function="transferToken", symbol="DAI", to=TO, amount="1")
    assert "no limits for DAI" in auth("token", TO, 0, chain, dai)


def test_swap_counts_what_is_given_up_to_the_router(capped):
    sm, auth, chain = capped
    swap = lambda asset, amount: _prepared(function="swap", assetIn=asset, assetOut="WETH", amountIn=str(amount),
                                           router=ROUTER)
    assert auth("swap", None, 0, chain, swap("USDC", 9_000_000)) is None
    assert "spending rule" in auth("swap", None, 0, chain, swap("USDC", 11_000_000))
    assert "spending rule" in auth("swap", None, ETH // 5, chain, swap("ETH", ETH // 5))


def test_lending_supply_is_a_payment_to_the_pool_and_the_rest_is_bounded_on_chain(capped):
    sm, auth, chain = capped
    supply = lambda amount, expected: _prepared(function="supply", action="supply", asset="ETH", amount=amount,
                                                expectedAmount=str(expected), pool=POOL)
    assert auth("lend", None, ETH // 10, chain, supply(str(ETH // 10), ETH // 10)) is None
    assert "spending rule" in auth("lend", None, ETH // 5, chain, supply(str(ETH // 5), ETH // 5))
    assert "spending rule" in auth("lend", None, 0, chain, supply("max", ETH))   # "max" counts what it will move
    for action in ("withdraw", "borrow", "repay"):
        assert auth("lend", None, 0, chain, _prepared(action=action, asset="ETH", amount="max")) is None
    assert "unknown lending action" in auth("lend", None, 0, chain, _prepared(action="flashloan"))


def test_wrap_and_pause_need_no_rule_but_unknown_kinds_are_refused(capped):
    sm, auth, chain = capped
    assert auth("wrap", None, 0, chain, _prepared(function="wrap")) is None
    assert auth("pause", None, 0, chain, _prepared(function="pause")) is None
    assert "no spending rule check" in auth("approve_all", None, 0, chain, _prepared())


def test_nft_mints_count_against_the_mint_rules():
    sm = _module(rt.nft_mints("0"))
    auth = make_authorizer(lambda: sm)
    assert "spending rule" in auth("nft", None, 0, sm.engine.chain_id, _prepared(function="mint", owner=OWNER))


def test_wrong_chain_and_missing_rules_refuse(capped):
    sm, auth, chain = capped
    assert "chain" in auth("send", TO, 1, chain + 1, _prepared())
    assert "not loaded" in make_authorizer(lambda: None)("send", TO, 1, chain, _prepared())


def test_the_24h_totals_are_read_at_signing_time():
    sm = _module(rt.daily_limit("0.15", "ETH"))
    auth = make_authorizer(lambda: sm)
    assert auth("send", TO, ETH // 10, sm.engine.chain_id, _prepared()) is None
    sm.ledger.record(sm.clock(), Wei(ETH // 10))                    # another payment went out meanwhile
    assert "spending rule" in auth("send", TO, ETH // 10, sm.engine.chain_id, _prepared())


def test_fingerprint_follows_rules_and_contacts_not_the_ledger():
    sm = _module(contacts={"bob": parse_address(TO)})
    before = rules_fingerprint(sm)
    sm.ledger.record(sm.clock(), Wei(1))
    assert rules_fingerprint(sm) == before
    sm.engine.commit(sm.engine.propose(rt.add_edit(rt.max_per_tx("1", "ETH"))))
    assert rules_fingerprint(sm) != before
    other = _module(contacts={"bob": parse_address(ROUTER)})
    assert rules_fingerprint(other) != rules_fingerprint(_module(contacts={"bob": parse_address(TO)}))
    assert rules_fingerprint(None) == "unavailable"


# ---------------------------------------------------------------- policy version on the signer

@pytest.fixture
def signer(monkeypatch):
    from policy_wallet import signer as signer_module
    s = object.__new__(SessionSigner)
    s.wallet, s.address, s.lock = WALLET, SENDER, RLock()
    s._pending, s._locked_until, s._fails = {}, 0, 0
    s.keystore = SimpleNamespace(needs_phone=False)
    s.policy = SignerPolicy(11155111, ETH, 2 * ETH, {})
    s.audit = Mock()
    s._reload_config = lambda *_: None
    s.rules = {"version": "r1"}
    s.rules_version = lambda: s.rules["version"]
    monkeypatch.setattr(signer_module, "decrypt_key", Mock(side_effect=AssertionError("must not unlock")))
    return s


def _register(s, kind="send"):
    tx = {"gas": 25_000, "maxFeePerGas": 400, "maxPriorityFeePerGas": 20, "accessList": [], "type": 2,
          "chainId": 11155111, "nonce": 0, "value": 0, "to": WALLET, "data": "0x"}
    import time
    prepared = s._register(kind, tx, ("execute", ()), "policy_wallet_send", ["line"], {"function": "execute"},
                           time.time(), ETH // 10, TO)
    return prepared.payload["pendingId"], prepared


def test_prepared_payload_carries_the_policy_version(signer):
    pid, prepared = _register(signer)
    assert prepared.payload["policyVersion"] == signer.policy_version()
    assert signer._policy_changed(signer._pending[pid]) is None


@pytest.mark.parametrize("change", ["limits", "rules", "wallet", "expiry"])
def test_any_policy_change_refuses_the_waiting_approval_before_unlocking(signer, change):
    from approval.models import digest
    pid, prepared = _register(signer)
    if change == "limits":
        signer.policy = SignerPolicy(11155111, ETH // 2, 2 * ETH, {})
    elif change == "rules":
        signer.rules["version"] = "r2"
    elif change == "wallet":
        signer.wallet = "0x" + "99" * 20
    else:
        signer.policy = SignerPolicy(11155111, ETH, 2 * ETH, {}, session_expires_at=10 ** 10)
    result = signer.approve_and_send(pid, digest(prepared), "password")
    assert result.status == "rejected" and "changed after this was prepared" in result.reason
    signer.audit.assert_any_call("policy_changed", pendingId=pid, prepared=prepared.payload["policyVersion"],
                                 now=signer.policy_version())


def test_a_freeze_is_never_held_back_by_a_policy_change(signer):
    from approval.models import digest
    pid, prepared = _register(signer, kind="pause")
    signer.rules["version"] = "r2"
    assert signer._policy_changed(signer._pending[pid]) is not None   # it did change, and still:
    with pytest.raises(AssertionError, match="must not unlock"):     # the approval goes on to unlock the key
        signer.approve_and_send(pid, digest(prepared), "password")
