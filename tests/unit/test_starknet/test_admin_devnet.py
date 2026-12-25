"""The admin panel on Starknet, end to end against starknet-devnet: a wallet is created, its account deployed and
changed by the OWNER through the owner page, and the session key pays from it.

The owner's wallet extension (Argent X, Braavos) cannot run here, so a harness plays it: it opens the owner page
like a browser, sends exactly the calls the page lists from the owner account (devnet's predeployed account 0, public
test keys), and reports the hash to the page's report URL as the page's script does. Everything after that is the
engine's own work: it settles the transaction from its own RPC and checks what it changed.

Needs a running devnet: starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET (127.0.0.1:5050). Skipped without.
The IcebergAccount class is declared from the shipped build (source/contracts-starknet/artifacts) when missing.
"""
import asyncio
import http.client
import json
import os
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytest.importorskip("starknet_py")

from starknet_py.hash.selector import get_selector_from_name  # noqa: E402

from approval.models import digest  # noqa: E402
from core import chain  # noqa: E402

DEVNET = os.environ.get("ICEBERG_STARKNET_DEVNET", "http://127.0.0.1:5050/rpc")
ARTIFACTS = Path(__file__).resolve().parents[3] / "source" / "contracts-starknet" / "artifacts"
PASSWORD = "correct horse battery staple"
UNIT = 10 ** 18


def _devnet(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(DEVNET, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:   # noqa: S310 - a local devnet URL
        return json.loads(r.read())


def _devnet_ready() -> str | None:
    try:
        if _devnet("starknet_chainId", []).get("result") != "0x534e5f5345504f4c4941":
            return "the devnet is not on SN_SEPOLIA (start it with --chain-id TESTNET)"
    except OSError:
        return f"no starknet-devnet at {DEVNET}"
    return None


pytestmark = pytest.mark.skipif(_devnet_ready() is not None, reason=_devnet_ready() or "")


def _accounts():
    return _devnet("devnet_getPredeployedAccounts", {})["result"]


def _account(i):
    from starknet_py.net.account.account import Account
    from starknet_py.net.full_node_client import FullNodeClient
    from starknet_py.net.models import StarknetChainId
    from starknet_py.net.signer.key_pair import KeyPair
    pre = _accounts()[i]
    return Account(address=pre["address"], client=FullNodeClient(node_url=DEVNET), chain=StarknetChainId.SEPOLIA,
                   key_pair=KeyPair.from_private_key(int(pre["private_key"], 16)))


def _canon(a: str) -> str:
    return f"0x{int(a, 16):064x}"


async def _declare_shipped():
    from starknet_wallet import deploy
    await deploy.declare_if_needed(_account(0), (ARTIFACTS / "IcebergAccount.contract_class.json").read_text(),
                                   (ARTIFACTS / "IcebergAccount.compiled_contract_class.json").read_text())


@pytest.fixture
def engine(tmp_path, monkeypatch):
    import iceberg_engine
    from iceberg_engine import admin, auth
    from iceberg_engine.owner_bridge import BRIDGE
    from policy_wallet import keystore
    previous = chain.set_active("starknet-sepolia")
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    monkeypatch.delenv("POLICY_WALLET_RPC_URL", raising=False)
    monkeypatch.setattr(keystore, "SCRYPT_N", 2 ** 10)
    monkeypatch.setattr(admin.webbrowser, "open", lambda *a, **k: True)
    monkeypatch.setattr(auth._A, "admin", _canon(_accounts()[0]["address"]))   # what the Starknet login sets (P5b)
    asyncio.run(_declare_shipped())
    ids = iter(range(1, 10 ** 6))

    def call(op, **params):
        out = json.loads(iceberg_engine.dispatch(json.dumps({"id": next(ids), "op": op, "params": params}),
                                                 lambda _: None))
        return out["result"] if out["kind"] == "result" else {"error": out["error"]}
    yield call
    for a in BRIDGE.open_actions():
        BRIDGE.cancel(a.token)
    chain.set_active(previous.key)


def _page_and_report(url, body):
    """GET the owner page like a browser, then POST its report with the page's own Origin."""
    u = urlsplit(url)
    host = f"{u.hostname}:{u.port}"
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    c.request("GET", u.path, headers={"Host": host})
    r = c.getresponse()
    page = r.read().decode()
    assert r.status == 200, page
    calls = json.loads(page.split("const A = ", 1)[1].split(";\n", 1)[0])["calls"]
    if body is None:
        return calls
    data = json.dumps(body)
    c.request("POST", u.path + "/report", data, {"Host": host, "Origin": f"http://{host}",
                                                 "Content-Type": "application/json", "Content-Length": str(len(data))})
    r = c.getresponse()
    assert r.status == 200, r.read()
    return calls


def _play_wallet(url, sender=0):
    """The owner's wallet: send exactly the page's calls from account `sender`, then report the hash."""
    from starknet_py.net.client_models import Call
    calls = _page_and_report(url, None)
    acct = _account(sender)

    async def send():
        sent = await acct.execute_v3([Call(int(c["contract_address"], 16), get_selector_from_name(c["entry_point"]),
                                           [int(v, 16) for v in c["calldata"]]) for c in calls], auto_estimate=True)
        await acct.client.wait_for_tx(sent.transaction_hash)
        return hex(sent.transaction_hash)
    tx_hash = asyncio.run(send())
    _page_and_report(url, {"state": "sent", "hash": tx_hash, "account": hex(acct.address)})
    return tx_hash


def _settled(call, token, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        out = call("admin.chain.wait", token=token, seen=-1)
        assert "token" in out, out
        if out["state"] not in ("waiting", "opened", "sent"):
            return out
        time.sleep(0.5)
    raise AssertionError("not settled")


def _owner_action(call, pid, action, sender=0, **args):
    begun = call("admin.chain.begin", id=pid, action=action, args=args)
    assert "token" in begun, begun          # a refused op answers {"error": {...}} only
    _play_wallet(begun["url"], sender)
    return _settled(call, begun["token"])


def _view(contract: str, function: str, *calldata: str) -> list[int]:
    out = _devnet("starknet_call", [{"contract_address": contract, "calldata": list(calldata),
                                     "entry_point_selector": hex(get_selector_from_name(function))}, "latest"])
    return [int(v, 16) for v in out["result"]]


def _strk_of(address: str) -> int:
    from starknet_wallet import tokens
    lo, hi = _view(hex(tokens.STRK.address), "balance_of", address)
    return lo + (hi << 128)


def _deployed_wallet(call, label="Daily"):
    assert call("admin.rpc.set", preset="devnet")["chain_id"] == "SN_SEPOLIA"
    pid = call("admin.create", label=label, password=PASSWORD)["profile"]["id"]
    bob = _canon(_accounts()[1]["address"])
    done = _owner_action(call, pid, "deploy", per_tx="5", daily="12", days=30, recipients=[bob], fund="20",
                         fee_per_tx="0.5", fee_daily="5")
    assert done["state"] == "confirmed" and done["record_error"] is None, done
    return pid, bob, done


def test_deploy_through_the_owner_page_then_the_session_key_pays(engine, tmp_path, monkeypatch):
    call = engine
    listed = call("admin.list")
    assert listed["can_deploy"] and listed["chains"] == [{"id": "SN_SEPOLIA", "label": "Starknet Sepolia"}]
    assert call("admin.status", id="nope")["error"]["code"] == "refused"
    pid, bob, done = _deployed_wallet(call)
    wallet = done["recorded"]["wallet"]
    assert done["contract"] == wallet and done["recorded"]["owner"] == _canon(_accounts()[0]["address"])
    assert done["signer"]["session"] == "active" and (done["signer"]["per_tx"], done["signer"]["daily"]) == ("5", "12")
    assert _strk_of(wallet) == 20 * UNIT                                  # funded in the same owner transaction
    status = call("admin.status", id=pid)
    assert status["rpc_error"] is None and status["chain"]["owner"] == _canon(_accounts()[0]["address"])
    assert status["chain"]["session_is_this_wallet"] and not status["chain"]["paused"]
    strk = next(t for t in status["chain"]["tokens"] if t["symbol"] == "STRK")
    assert (strk["per_tx"], strk["daily"]) == ("5", "12") and status["chain"]["fee_per_tx"] == "0.5"
    assert status["policy"]["per_tx"] == "5" and status["policy"]["chain_id"] == "SN_SEPOLIA"

    # the session key of the deployed wallet pays, through the signer reading this wallet's own folder
    from starknet_wallet.rpc import StarknetRpc
    from starknet_wallet.signer import StarknetSessionSigner
    monkeypatch.setenv("ICEBERG_SESSION_HOME", str(tmp_path / "profiles" / pid))
    signer = StarknetSessionSigner(StarknetRpc(DEVNET))
    before = _strk_of(bob)
    prepared = signer.prepare_send(bob, 2 * UNIT, "bob")
    result = signer.approve_and_send(prepared.payload["pendingId"], digest(prepared), PASSWORD)
    assert result.status == "sent" and result.extra.get("mined"), result
    assert _strk_of(bob) == before + 2 * UNIT


def test_owner_changes_follow_the_accounts_rules_and_the_signer_follows_them(engine, tmp_path):
    call = engine
    pid, bob, done = _deployed_wallet(call, "Ops")
    wallet = done["recorded"]["wallet"]

    lowered = _owner_action(call, pid, "token_limits", symbol="STRK", per_tx="1", daily="12")
    assert lowered["state"] == "confirmed" and lowered["title"] == "Lower the STRK limits"
    assert lowered["signer"]["per_tx"] == "1"                              # the signer's copy follows the account

    # a delay: from now on a change that adds power is queued, then run once it is due
    assert _owner_action(call, pid, "delay", seconds=60)["state"] == "confirmed"
    carol = _canon(_accounts()[2]["address"])
    queued = _owner_action(call, pid, "add_recipient", address=carol)
    assert queued["state"] == "confirmed" and queued["title"] == "Queue: Allow a recipient", queued
    qid = queued["recorded"]["queued_id"]
    status = call("admin.status", id=pid)
    assert status["queued"] == [{"id": qid, "title": "Allow a recipient"}] and status["chain"]["delay"] == 60
    early = call("admin.chain.begin", id=pid, action="run_queued", args={"queued_id": qid})
    assert early["error"]["code"] == "refused" and "can run after" in early["error"]["message"]
    _devnet("devnet_increaseTime", {"time": 120})
    _devnet("devnet_createBlock", {})
    ran = _owner_action(call, pid, "run_queued", queued_id=qid)
    assert ran["state"] == "confirmed" and ran["record_error"] is None, ran
    assert _view(wallet, "is_allowed_recipient", carol) == [1]
    assert call("admin.status", id=pid)["queued"] == []

    # pausing takes power away: immediate despite the delay, and the local switch follows it
    paused = _owner_action(call, pid, "pause")
    assert paused["state"] == "confirmed" and paused["title"] == "Pause the account"
    status = call("admin.status", id=pid)
    assert status["chain"]["paused"] and status["profile"]["frozen_offchain"]


def test_a_deployment_sent_from_another_account_is_not_recorded(engine):
    call = engine
    assert call("admin.rpc.set", preset="devnet")["chain_id"] == "SN_SEPOLIA"
    pid = call("admin.create", label="Elsewhere", password=PASSWORD)["profile"]["id"]
    begun = call("admin.chain.begin", id=pid, action="deploy",
                 args={"per_tx": "1", "daily": "2", "days": 1, "recipients": []})
    _play_wallet(begun["url"], sender=2)            # the UDC mixes the sender into the salt: deployed elsewhere
    out = _settled(call, begun["token"])
    assert out["state"] == "confirmed" and out["recorded"] is None
    assert "no contract" in out["record_error"] and "Nothing was recorded" in out["record_error"]
    assert call("admin.status", id=pid)["profile"]["wallet"] is None


def test_what_starknet_does_not_have_is_refused_by_name(engine):
    call = engine
    pid = call("admin.create", label="w", password=PASSWORD)["profile"]["id"]
    out = call("admin.private.add", id=pid, name="x", pv1="pv1")
    assert out["error"] == {"code": "refused",
                            "message": "Private payments are not available on Starknet Sepolia in this version."}
    assert "not available on Starknet Sepolia" in call("admin.chain.details", id=pid)["error"]["message"]
    assert call("admin.create", label="v", password=PASSWORD, chain_id=11155111)["error"]["code"] == "refused"
    assert call("admin.rpc.set", url="http://127.0.0.1:1/rpc")["error"]["code"] == "rpc"
    assert call("admin.chain.begin", id=pid, action="pause", args={})["error"]["message"].startswith("Deploy this")
