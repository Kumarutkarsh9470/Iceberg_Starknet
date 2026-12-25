"""StarknetSessionSigner against a real sequencer (starknet-devnet): prepare, approve, broadcast, receipts, refusals.

Needs a running devnet and the built contract:
    starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET          (Linux / WSL; 127.0.0.1:5050)
    cd source/contracts-starknet && scarb build                         (target/dev)
    ICEBERG_STARKNET_ARTIFACTS=<.../target/dev> pytest tests/unit/test_starknet
Skipped when either is missing. Uses only devnet's predeployed accounts (public test keys).
"""
import asyncio
import json
import os
import time
import urllib.request
from pathlib import Path

import pytest

from approval.models import digest
from core import chain

DEVNET = os.environ.get("ICEBERG_STARKNET_DEVNET", "http://127.0.0.1:5050/rpc")
ARTIFACTS = os.environ.get("ICEBERG_STARKNET_ARTIFACTS")
PASSWORD = "correct horse battery staple"
DAY = 86400
STRK_UNIT = 10 ** 18


def _devnet(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(DEVNET, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:   # noqa: S310 - a local devnet URL
        return json.loads(r.read())


def _devnet_ready() -> str | None:
    if not ARTIFACTS or not (Path(ARTIFACTS) / "iceberg_account_IcebergAccount.contract_class.json").exists():
        return "set ICEBERG_STARKNET_ARTIFACTS to the contract's scarb build output (target/dev)"
    try:
        if _devnet("starknet_chainId", []).get("result") != "0x534e5f5345504f4c4941":
            return "the devnet is not on SN_SEPOLIA (start it with --chain-id TESTNET)"
    except OSError:
        return f"no starknet-devnet at {DEVNET}"
    return None


pytestmark = pytest.mark.skipif(_devnet_ready() is not None, reason=_devnet_ready() or "")


@pytest.fixture
def starknet_chain():
    previous = chain.set_active("starknet-sepolia")
    yield
    chain.set_active(previous.key)


async def _deploy(per_tx: int, daily: int, fee_per_tx: int, fee_daily: int, fund: int, eth_limits=None):
    from starknet_py.net.account.account import Account
    from starknet_py.net.client_models import Call
    from starknet_py.net.full_node_client import FullNodeClient
    from starknet_py.net.signer.key_pair import KeyPair
    from starknet_py.hash.selector import get_selector_from_name
    from starknet_wallet import deploy, tokens

    client = FullNodeClient(node_url=DEVNET)
    pre = _devnet("devnet_getPredeployedAccounts", {})["result"]
    owner = Account(address=pre[0]["address"], client=client, chain=int(await client.get_chain_id(), 16),
                    key_pair=KeyPair.from_private_key(int(pre[0]["private_key"], 16)))
    art = Path(ARTIFACTS)
    class_hash, abi = await deploy.declare_if_needed(
        owner, (art / "iceberg_account_IcebergAccount.contract_class.json").read_text(),
        (art / "iceberg_account_IcebergAccount.compiled_contract_class.json").read_text())
    session = deploy.new_session_key()
    now = (await client.get_block("latest")).timestamp
    limits = [deploy.TokenLimit(tokens.STRK.address, per_tx, daily)]
    if eth_limits:
        limits.append(deploy.TokenLimit(tokens.ETH.address, *eth_limits))
    address = await deploy.deploy_account(
        owner, class_hash, abi, owner_address=int(pre[0]["address"], 16), session_public_key=session.public_key,
        session_expiry=now + 30 * DAY, recipients=[int(pre[1]["address"], 16)], tokens=limits,
        fee_per_tx=fee_per_tx, fee_daily=fee_daily)
    for tok, amount in ((tokens.STRK, fund), (tokens.ETH, STRK_UNIT if eth_limits else 0)):
        if amount:
            sent = await owner.execute_v3(Call(tok.address, get_selector_from_name("transfer"), [address, amount, 0]),
                                          auto_estimate=True)
            await client.wait_for_tx(sent.transaction_hash)
    return address, session, int(pre[1]["address"], 16)


@pytest.fixture
def wallet(tmp_path, monkeypatch, starknet_chain):
    """A fresh account (STRK 5 per payment, 12 a day; fee caps 0.1 / 1 STRK; funded 20 STRK) and a signer for it."""
    from starknet_wallet import deploy
    from starknet_wallet.rpc import StarknetRpc
    from starknet_wallet.signer import StarknetSessionSigner

    def make(per_tx=5 * STRK_UNIT, daily=12 * STRK_UNIT, fee_per_tx=10 ** 17, fee_daily=10 ** 18, fund=20 * STRK_UNIT,
             signer_per_tx=None, signer_daily=None, eth_limits=None):
        address, session, bob = asyncio.run(_deploy(per_tx, daily, fee_per_tx, fee_daily, fund, eth_limits))
        folder = tmp_path / f"w{address:x}"[:12]
        monkeypatch.setenv("ICEBERG_SESSION_HOME", str(folder))
        deploy.write_wallet_folder(folder, session=session, password=PASSWORD, account=address,
                                   chain="starknet-sepolia", max_per_tx=signer_per_tx or per_tx,
                                   daily_limit=signer_daily or daily)
        return StarknetSessionSigner(StarknetRpc(DEVNET)), f"0x{bob:064x}"
    return make


def _strk_balance(signer, who: str) -> int:
    from starknet_wallet import tokens
    lo, hi = signer.rpc.view(tokens.STRK.address, "balance_of", int(who, 16))
    return lo + (hi << 128)


def test_status_reads_the_account(wallet):
    signer, _ = wallet()
    s = signer.status()
    assert s["session_active"] and s["native_symbol"] == "STRK" and s["chain"] == "starknet-sepolia"
    assert (s["per_tx_eth"], s["daily_eth"], s["remaining_today_eth"], s["balance_eth"]) == ("5", "12", "12", "20")
    assert not s["frozen_onchain"] and not s["frozen_offchain"] and s["fee_cap_per_tx"] == "0.1"


def test_a_send_is_prepared_approved_and_mined(wallet):
    signer, bob = wallet()
    before = _strk_balance(signer, bob)
    prepared = signer.prepare_send(bob, 2 * STRK_UNIT, "bob")
    p = prepared.payload
    assert p["call"] == {"function": "transfer", "token": f"0x{0x04718F5A0FC34CC1AF16A1CDEE98FFB20C31F5CD61D6AB07201858F4287C938D:064x}",
                         "symbol": "STRK", "to": bob, "amount": str(2 * STRK_UNIT), "decimals": 18,
                         "recipientName": "bob", "valueWei": str(2 * STRK_UNIT)}
    assert any(line.startswith("Send 2 STRK to bob") for line in prepared.summary)
    assert int(p["maxFee"]) <= 10 ** 17
    assert signer.approve_and_send(p["pendingId"], digest(prepared), "wrong").status == "bad_password"
    result = signer.approve_and_send(p["pendingId"], digest(prepared), PASSWORD)
    assert result.status == "sent" and result.extra.get("mined"), result
    assert result.tx_hash == p["txHash"]
    assert _strk_balance(signer, bob) == before + 2 * STRK_UNIT
    assert signer.spent_today() == 2 * STRK_UNIT
    assert signer.outcome(p["pendingId"])["valueWei"] == str(2 * STRK_UNIT)
    # used once: a second approval returns the same outcome and sends nothing
    assert signer.approve_and_send(p["pendingId"], digest(prepared), PASSWORD).tx_hash == result.tx_hash
    assert _strk_balance(signer, bob) == before + 2 * STRK_UNIT


def test_refusals_before_anything_is_signed(wallet):
    from policy_wallet.signer import PolicyWalletRefused
    signer, bob = wallet(signer_per_tx=3 * STRK_UNIT)
    eve = "0x" + "e7e".rjust(64, "0")
    with pytest.raises(PolicyWalletRefused, match="allow-list"):
        signer.prepare_send(eve, STRK_UNIT)
    with pytest.raises(PolicyWalletRefused, match="per-payment limit of 3 STRK"):   # the signer's own, stricter
        signer.prepare_send(bob, 4 * STRK_UNIT)
    with pytest.raises(PolicyWalletRefused, match="Starknet recipient"):
        signer.prepare_send("0x" + "1" * 40 + "zz", STRK_UNIT)
    with pytest.raises(PolicyWalletRefused, match="not a token"):
        signer.prepare_send_token("USDC", bob, 1)
    with pytest.raises(PolicyWalletRefused, match="not available on Starknet"):
        signer.prepare_swap("STRK", "ETH", 1, 50)


def test_on_chain_limit_is_checked_before_the_card(wallet):
    from policy_wallet.signer import PolicyWalletRefused
    signer, bob = wallet(per_tx=5 * STRK_UNIT, signer_per_tx=10 * STRK_UNIT, signer_daily=50 * STRK_UNIT)
    with pytest.raises(PolicyWalletRefused, match="on-chain per-payment limit"):
        signer.prepare_send(bob, 6 * STRK_UNIT)


def test_fee_cap_too_low_is_refused_before_the_card(wallet):
    from policy_wallet.signer import PolicyWalletRefused
    signer, bob = wallet(fee_per_tx=10 ** 12)
    with pytest.raises(PolicyWalletRefused, match="fee cap"):
        signer.prepare_send(bob, STRK_UNIT)


def test_a_changed_entry_is_never_signed(wallet):
    from starknet_wallet import tx as T
    signer, bob = wallet()
    prepared = signer.prepare_send(bob, STRK_UNIT)
    pid = prepared.payload["pendingId"]
    assert signer.approve_and_send(pid, "0" * 64, PASSWORD).status == "rejected"      # not the digest shown
    prepared = signer.prepare_send(bob, STRK_UNIT)
    pid = prepared.payload["pendingId"]
    entry = signer._pending[pid]
    b = entry.tx["bounds"]
    entry.tx["bounds"] = T.Bounds(b.l1_gas, b.l1_data_gas, (b.l2_gas[0] * 2, b.l2_gas[1]))   # tampered in memory
    result = signer.approve_and_send(pid, digest(prepared), PASSWORD)
    assert result.status == "rejected" and "does not match" in result.reason


def test_freeze_on_chain_then_nothing_is_prepared(wallet):
    from policy_wallet.signer import PolicyWalletRefused
    signer, bob = wallet()
    signer.freeze_offchain("test")
    with pytest.raises(PolicyWalletRefused, match="frozen"):
        signer.prepare_send(bob, STRK_UNIT)
    prepared = signer.prepare_pause()
    result = signer.approve_and_send(prepared.payload["pendingId"], digest(prepared), PASSWORD)
    assert result.status == "sent", result
    assert signer.status()["frozen_onchain"] is True
    assert signer.prepare_pause() is None


def test_a_token_send_uses_the_token_limits(wallet):
    signer, bob = wallet(eth_limits=(STRK_UNIT // 10, STRK_UNIT // 5))
    from starknet_wallet import tokens
    prepared = signer.prepare_send_token("eth", bob, STRK_UNIT // 20)
    assert prepared.payload["call"]["symbol"] == "ETH" and "valueWei" not in prepared.payload["call"]
    result = signer.approve_and_send(prepared.payload["pendingId"], digest(prepared), PASSWORD)
    assert result.status == "sent", result
    assert signer.spent_today() == 0          # the signer's own limits are for the native asset
    lo, hi = signer.rpc.view(signer._account, "token_remaining_today", tokens.ETH.address)
    assert lo + (hi << 128) == STRK_UNIT // 5 - STRK_UNIT // 20


def test_expired_approval_window(wallet, monkeypatch):
    signer, bob = wallet()
    prepared = signer.prepare_send(bob, STRK_UNIT)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 3600)
    result = signer.approve_and_send(prepared.payload["pendingId"], digest(prepared), PASSWORD)
    assert result.status == "rejected" and "window closed" in result.reason
