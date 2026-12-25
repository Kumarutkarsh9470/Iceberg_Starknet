"""Admin login on Starknet, end to end against starknet-devnet (iceberg_engine/auth_starknet.py).

A harness plays the wallet: it opens the login page like a browser, signs the page's SNIP-12 typed data with a devnet
account (public test keys) as Argent X or Braavos would, and reports the signature as the page's script does. The
engine then asks that account's contract through the RPC whether the signature is its own.

Needs a running devnet: starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET (127.0.0.1:5050). Skipped without.
"""
import http.client
import json
import os
import urllib.request
from urllib.parse import urlsplit

import pytest

pytest.importorskip("starknet_py")

from core import chain  # noqa: E402

DEVNET = os.environ.get("ICEBERG_STARKNET_DEVNET", "http://127.0.0.1:5050/rpc")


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


def _account(i):
    from starknet_py.net.account.account import Account
    from starknet_py.net.full_node_client import FullNodeClient
    from starknet_py.net.models import StarknetChainId
    from starknet_py.net.signer.key_pair import KeyPair
    pre = _devnet("devnet_getPredeployedAccounts", {})["result"][i]
    return Account(address=pre["address"], client=FullNodeClient(node_url=DEVNET), chain=StarknetChainId.SEPOLIA,
                   key_pair=KeyPair.from_private_key(int(pre["private_key"], 16)))


@pytest.fixture
def engine(tmp_path, monkeypatch):
    import iceberg_engine
    from iceberg_engine import admin, auth, payments
    from iceberg_engine.owner_bridge import BRIDGE
    previous = chain.set_active("starknet-sepolia")
    monkeypatch.setenv("ICEBERG_SESSION_ROOT", str(tmp_path))
    monkeypatch.delenv("ICEBERG_SESSION_HOME", raising=False)
    monkeypatch.delenv("POLICY_WALLET_RPC_URL", raising=False)
    monkeypatch.setattr(admin.webbrowser, "open", lambda *a, **k: True)
    payments._logout("test start")
    monkeypatch.setattr(auth._A, "admin", None)
    monkeypatch.setattr(auth._A, "account", None)
    ids = iter(range(1, 10 ** 6))

    def call(op, **params):
        out = json.loads(iceberg_engine.dispatch(json.dumps({"id": next(ids), "op": op, "params": params}),
                                                 lambda _: None))
        return out["result"] if out["kind"] == "result" else {"error": out["error"]}
    yield call
    for a in BRIDGE.open_logins():
        BRIDGE.cancel(a.token)
    chain.set_active(previous.key)


def _page(url):
    u = urlsplit(url)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    c.request("GET", u.path, headers={"Host": f"{u.hostname}:{u.port}"})
    r = c.getresponse()
    page = r.read().decode()
    assert r.status == 200, page
    return json.loads(page.split("const A = ", 1)[1].split(";\n", 1)[0])


def _report(url, body):
    u = urlsplit(url)
    host = f"{u.hostname}:{u.port}"
    data = json.dumps(body)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    c.request("POST", u.path + "/report", data, {"Host": host, "Origin": f"http://{host}",
                                                 "Content-Type": "application/json", "Content-Length": str(len(data))})
    r = c.getresponse()
    return r.status, r.read().decode()


def _sign_in(call, signer=0, claim=None, signature=None, rpc="devnet"):
    """Begin a login (with `rpc` chosen on the login card; None: none chosen), sign its typed data with devnet
    account `signer`, report it as account `claim`."""
    begun = call("auth.admin.begin", **({"rpc": rpc} if rpc is not None else {}))
    assert "token" in begun, begun
    data = _page(begun["url"])
    acct = _account(signer)
    sig = signature or [hex(v) for v in acct.sign_message(data["typedData"])]
    claimed = claim if claim is not None else hex(acct.address)
    assert _report(begun["url"], {"state": "signed", "signature": sig, "account": claimed})[0] == 200
    return call("auth.admin.wait", token=begun["token"], seen=-1), data, sig


def test_the_account_contract_accepts_the_admins_signature(engine):
    call = engine
    out = call("auth.admin.begin")
    assert out["error"]["code"] == "refused" and "Choose a Starknet Sepolia RPC" in out["error"]["message"]
    done, data, _ = _sign_in(call)
    assert done.get("logged_in") is True, done
    me = f"0x{_account(0).address:064x}"
    assert done["auth"]["role"] == "admin" and done["auth"]["admin"] == me
    assert data["typedData"]["domain"] == {"name": "Iceberg", "version": "1", "chainId": "SN_SEPOLIA", "revision": "1"}
    from policy_wallet import config
    assert config.saved_rpc_url() == "http://127.0.0.1:5050/rpc"          # the login's RPC is now the admin's own
    listed = call("admin.list")
    assert listed["rpc"]["host"] == "127.0.0.1" and listed["profiles"] == []


def test_a_signature_by_another_account_or_for_another_login_is_refused(engine):
    call = engine
    other = hex(_account(0).address)
    done, _, _ = _sign_in(call, signer=1, claim=other)                     # account 1 signs, claims to be account 0
    assert done["error"]["code"] == "refused" and "not your account's" in done["error"]["message"]
    first, _, sig = _sign_in(call)
    assert first.get("logged_in") is True
    call("auth.logout")
    replay, _, _ = _sign_in(call, signature=sig)                           # a new nonce: the old signature is not it
    assert replay["error"]["code"] == "refused"
    nobody, _, _ = _sign_in(call, claim="0x" + "5" * 63)                   # no account contract there
    assert nobody["error"]["code"] == "refused" and "did not accept" in nobody["error"]["message"]
    assert call("auth.status")["role"] is None


def test_what_starknet_does_not_have_is_refused_by_name(engine):
    call = engine
    assert "phone" in call("auth.admin.begin", via="phone", rpc="devnet")["error"]["message"]
    out = call("auth.account.login", address="0x" + "1" * 40, password="x" * 12)
    assert out["error"] == {"code": "refused", "message": "PC accounts are not available on Starknet Sepolia in this version."}
    assert call("auth.account.create.begin")["error"]["code"] == "refused"
    assert call("auth.account.list") == {"accounts": []}


def test_the_next_login_uses_the_rpc_the_last_one_was_checked_through(engine):
    call = engine
    shown = call("auth.status")["chain"]
    assert (shown["name"], shown["native"], shown["owner_wallet"], shown["address_chars"]) == \
        ("Starknet Sepolia", "STRK", "Argent X or Braavos", 66)
    assert shown["phone"] is False and shown["pc_accounts"] is False and "private" not in shown["capabilities"]
    assert shown["login_rpc"]["host"] is None and {"id": "devnet", "label": "Local starknet-devnet (127.0.0.1:5050)"} in \
        shown["login_rpc"]["presets"]
    first, _, _ = _sign_in(call)
    assert first.get("logged_in") is True, first
    call("auth.logout")
    assert call("auth.status")["chain"]["login_rpc"]["host"] == "127.0.0.1"
    again, _, _ = _sign_in(call, rpc=None)                                  # nothing chosen: the remembered RPC
    assert again.get("logged_in") is True, again
    from policy_wallet import config
    assert config.saved_rpc_url() == "http://127.0.0.1:5050/rpc" and config.rpc_origin() == "own"
    call("auth.logout")
    # another RPC chosen on the card checks this login and the next, but the admin's own choice stays as it was
    third, _, _ = _sign_in(call, rpc="http://localhost:5050/rpc")
    assert third.get("logged_in") is True, third
    assert config.login_rpc_url() == "http://localhost:5050/rpc"
    assert config.saved_rpc_url() == "http://127.0.0.1:5050/rpc"
