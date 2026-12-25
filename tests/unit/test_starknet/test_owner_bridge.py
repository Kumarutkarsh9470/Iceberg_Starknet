"""The owner bridge's Starknet action kind (iceberg_engine/owner_bridge.py): what a Starknet page may report, and the
page itself. The engine settles every Starknet action from its own RPC (settle); a page never reports a result."""
import http.client
import json
from urllib.parse import urlsplit

import pytest

from iceberg_engine.owner_bridge import Bridge

OWNER = "0x064b48806902a367c8598f4f95c305e8c1a1acba5f082d294a43793113115691"
ACCOUNT = f"0x{0x123456789ABCDEF0123456789ABCDEF:064x}"
TX = {"starknet": True, "chainId": "SN_SEPOLIA", "chain_name": "Starknet Sepolia", "owner": OWNER, "deploy": False,
      "expected": None, "calls": [{"contract_address": ACCOUNT, "entry_point": "pause", "calldata": []}]}


@pytest.fixture
def bridge():
    b = Bridge()
    yield b
    if b._server is not None:
        b._server.shutdown()
        b._server.server_close()


def test_a_starknet_page_reports_a_hash_and_never_a_result(bridge):
    a = bridge.register("Pause the account", ["The session key can send nothing."], dict(TX), {"action": "pause"})
    assert bridge.report(a.token, {"state": "sent"}) == (400, "sent needs a hash")
    assert bridge.report(a.token, {"state": "sent", "hash": "0x" + "1" * 65}) == (400, "bad hash")
    assert bridge.report(a.token, {"state": "sent", "hash": "0x" + "f" * 64}) == (400, "bad hash")      # above the field
    assert bridge.report(a.token, {"state": "sent", "hash": "0xabc", "contract": ACCOUNT})[0] == 400
    assert bridge.report(a.token, {"state": "sent", "hash": "0xabc", "account": "0x"})[0] == 400
    assert bridge.report(a.token, {"state": "opened", "error": "Rejected in the wallet."}) == (200, "ok")
    assert bridge.report(a.token, {"state": "sent", "hash": "0xABC", "account": OWNER[:2] + OWNER[3:]}) == (200, "ok")
    a = bridge.get(a.token)
    assert a.state == "sent" and a.hash == "0x" + "0" * 61 + "abc" and a.account == OWNER and a.error is None
    # once sent, only the engine settles it: a page cannot claim confirmed or failed
    assert bridge.report(a.token, {"state": "confirmed", "hash": "0xabc"})[0] == 409
    assert bridge.report(a.token, {"state": "failed", "hash": "0xabc"})[0] == 409
    bridge.settle(a.token, False, None, "Iceberg: not owner")
    a = bridge.get(a.token)
    assert (a.state, a.error) == ("failed", "Iceberg: not owner")


def test_settle_takes_the_engine_computed_address_of_a_deployment(bridge):
    a = bridge.register("Deploy", [], {**TX, "deploy": True, "expected": ACCOUNT}, {"action": "deploy"})
    bridge.report(a.token, {"state": "sent", "hash": "0x1"})
    bridge.settle(a.token, True, "0x1234")                    # not the engine's form: ignored
    assert bridge.get(a.token).contract is None
    b = bridge.register("Deploy", [], {**TX, "deploy": True, "expected": ACCOUNT}, {"action": "deploy"})
    bridge.report(b.token, {"state": "sent", "hash": "0x2"})
    bridge.settle(b.token, True, ACCOUNT)
    assert (bridge.get(b.token).state, bridge.get(b.token).contract) == ("confirmed", ACCOUNT)


def test_ethereum_actions_keep_their_own_rules(bridge):
    a = bridge.register("x", [], {"chainId": 11155111, "to": "0x" + "1" * 40, "data": "0x", "value": "0x0",
                                  "deploy": False, "owner": None}, {})
    assert bridge.report(a.token, {"state": "sent", "hash": "0xabc"}) == (400, "bad hash")
    assert bridge.report(a.token, {"state": "sent", "hash": "0x" + "a" * 64}) == (200, "ok")
    assert bridge.report(a.token, {"state": "confirmed", "hash": "0x" + "a" * 64}) == (200, "ok")


def _get(url):
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    conn.request("GET", parts.path, headers={"Host": f"{parts.hostname}:{parts.port}"})
    r = conn.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode()


def test_the_starknet_page_asks_the_injected_wallet_for_exactly_these_calls(bridge):
    lines = ["New IcebergAccount at <script>alert(1)</script>"]
    a = bridge.register("Deploy this wallet's account", lines,
                        {**TX, "deploy": True, "expected": ACCOUNT,
                         "calls": [{"contract_address": "0x" + "2" * 64, "entry_point": "deployContract",
                                    "calldata": ["0x1", "0x2"]}]}, {"action": "deploy"})
    status, headers, page = _get(bridge.url(a.token))
    assert status == 200 and "script-src 'nonce-" in headers["Content-Security-Policy"]
    assert "connect-src 'self'" in headers["Content-Security-Policy"]
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "window.ethereum" not in page and "wallet_addInvokeTransaction" in page
    assert "window.starknet_argentX" in page and "window.starknet_braavos" in page
    data = json.loads(page.split("const A = ", 1)[1].split(";\n", 1)[0])
    assert data["calls"] == [{"contract_address": "0x" + "2" * 64, "entry_point": "deployContract",
                              "calldata": ["0x1", "0x2"]}]
    assert data["chainHex"] == "0x534e5f5345504f4c4941" and data["owner"] == OWNER and data["deploy"] is True
    assert bridge.get(a.token).state == "opened"


LOGIN = {"starknet": True, "message": "Iceberg admin login.", "typed_data": {"primaryType": "Login"}, "accounts": [],
         "chainId": "SN_SEPOLIA", "chain_name": "Starknet Sepolia"}


def test_a_starknet_login_reports_the_wallets_signature_and_the_account(bridge):
    a = bridge.register("Log in as admin", [], dict(LOGIN), {"action": "login"})
    assert bridge.open_logins() == [a] and bridge.open_actions() == []
    for body in [{"state": "signed", "account": OWNER},                                    # no signature
                 {"state": "signed", "signature": "0x1", "account": OWNER},               # not a list
                 {"state": "signed", "signature": [], "account": OWNER},
                 {"state": "signed", "signature": ["0x1"] * 33, "account": OWNER},
                 {"state": "signed", "signature": ["0xzz"], "account": OWNER},
                 {"state": "signed", "signature": ["0x1"]},                               # no account
                 {"state": "signed", "signature": ["0x1"], "account": OWNER, "hash": "0x1"},
                 {"state": "opened", "signature": ["0x1"]}]:
        assert bridge.report(a.token, body)[0] == 400, body
    assert bridge.report(a.token, {"state": "sent", "hash": "0x1"})[0] == 409            # a login sends nothing
    assert bridge.get(a.token).signature is None
    assert bridge.report(a.token, {"state": "signed", "signature": ["0x01", "0xABC"],
                                   "account": OWNER[:2] + OWNER[3:]}) == (200, "ok")
    a = bridge.get(a.token)
    assert a.state == "signed" and a.account == OWNER
    assert a.signature == ["0x" + "0" * 63 + "1", "0x" + "0" * 61 + "abc"]
    assert bridge.report(a.token, {"state": "signed", "signature": ["0x2"], "account": OWNER})[0] == 409


def test_the_login_page_shows_the_message_and_carries_the_typed_data(bridge):
    a = bridge.register("Log in as admin", [], {**LOGIN, "message": "Sign <this>"}, {"action": "login"})
    status, headers, page = _get(bridge.url(a.token))
    assert status == 200 and "Sign &lt;this&gt;" in page and "wallet_signTypedData" in page
    assert "window.ethereum" not in page and "personal_sign" not in page
    data = json.loads(page.split("const A = ", 1)[1].split(";\n", 1)[0])
    assert data == {"typedData": {"primaryType": "Login"}, "accounts": [], "chainHex": "0x534e5f5345504f4c4941",
                    "chainName": "Starknet Sepolia"}
