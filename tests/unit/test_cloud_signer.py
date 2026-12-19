"""Cloud key signer (iceberg_engine.cloud_signer): device processes get a ticket, not the key. What it signs is
decoded and checked in the engine; it signs only EIP-155 legacy and EIP-1559 transactions."""

# TUNABLE PARAMETERS
KEY = "0x" + "42" * 32
OTHER_KEY = "0x" + "43" * 32
CHAIN = 31337

import http.client
import json
from urllib.parse import urlparse

import pytest
import rlp
from eth_account import Account
from eth_keys import keys as ek
from eth_utils import keccak, to_bytes, to_checksum_address


def _addr(a):
    return to_bytes(hexstr=a) if a else b""


def unsigned_legacy(tx: dict) -> str:
    return "0x" + rlp.encode([tx["nonce"], tx["gasPrice"], tx["gas"], _addr(tx["to"]), tx["value"], tx["data"],
                              tx["chainId"], 0, 0]).hex()


def unsigned_1559(tx: dict) -> str:
    return "0x02" + rlp.encode([tx["chainId"], tx["nonce"], tx["maxPriorityFeePerGas"], tx["maxFeePerGas"], tx["gas"],
                                _addr(tx["to"]), tx["value"], tx["data"], []]).hex()


def recover(tx: dict, body: dict) -> str:
    unsigned = unsigned_1559(tx) if "maxFeePerGas" in tx else unsigned_legacy(tx)
    sig = ek.Signature(vrs=(body["y_parity"], int(body["r"], 16), int(body["s"], 16)))
    return sig.recover_public_key_from_msg_hash(keccak(hexstr=unsigned)).to_checksum_address()


def post(url: str, token: str | None, body, headers: dict | None = None, host: str | None = None):
    u = urlparse(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    h = {"Content-Type": "application/json", "Content-Length": str(len(data))}
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    h.update(headers or {})
    conn.putrequest("POST", "/sign", skip_host=True)
    conn.putheader("Host", host or f"127.0.0.1:{u.port}")
    for k, v in h.items():
        conn.putheader(k, v)
    conn.endheaders(data)
    r = conn.getresponse()
    out = r.status, json.loads(r.read() or b"{}")
    conn.close()
    return out


def _legacy(**over):
    return {"chainId": CHAIN, "nonce": 3, "gasPrice": 2 * 10**9, "gas": 50_000, "to": "0x" + "ab" * 20,
            "value": 0, "data": b"\x12\x34", **over}


def _eip1559(**over):
    return {"chainId": CHAIN, "nonce": 4, "maxPriorityFeePerGas": 10**9, "maxFeePerGas": 3 * 10**9, "gas": 80_000,
            "to": "0x" + "cd" * 20, "value": 7, "data": b"", **over}


@pytest.fixture
def signer():
    from iceberg_engine import cloud_signer
    s = cloud_signer.Signer()
    yield s
    s.close_all()
    if s._server is not None:
        s._server.shutdown()
        s._server.server_close()


@pytest.fixture
def ticket(signer):
    return signer.open({"gas": to_bytes(hexstr=KEY), "relay": to_bytes(hexstr=OTHER_KEY)})


def test_signatures_match_eth_account(signer, ticket):
    for tx, unsigned in ((_legacy(), unsigned_legacy(_legacy())), (_eip1559(), unsigned_1559(_eip1559()))):
        code, body = post(ticket["url"], ticket["token"], {"account": "gas", "tx": unsigned})
        assert code == 200, body
        assert body["from"] == Account.from_key(KEY).address == recover(tx, body)
        ref = Account.sign_transaction({**tx, "to": to_checksum_address(tx["to"]),
                                        **({"type": 2} if "maxFeePerGas" in tx else {})}, KEY)
        assert (int(body["r"], 16), int(body["s"], 16)) == (ref.r, ref.s)
    code, body = post(ticket["url"], ticket["token"], {"account": "relay", "tx": unsigned_legacy(_legacy())})
    assert code == 200 and body["from"] == Account.from_key(OTHER_KEY).address
    assert ticket["addresses"] == {"gas": Account.from_key(KEY).address, "relay": Account.from_key(OTHER_KEY).address}


def test_contract_creation_is_signed(ticket):
    tx = _eip1559(to=None, data=b"\x60\x80" * 100, value=0)
    code, body = post(ticket["url"], ticket["token"], {"account": "gas", "tx": unsigned_1559(tx)})
    assert code == 200 and recover(tx, body) == Account.from_key(KEY).address


@pytest.mark.parametrize("unsigned, why", [
    ("0x" + keccak(b"x").hex(), "legacy (EIP-155) and EIP-1559"),                                             # a bare hash
    ("0x05" + rlp.encode([CHAIN, "0x" + "ab" * 20, 0]).hex(), "legacy (EIP-155) and EIP-1559"),  # 7702 authorization
    ("0x04" + rlp.encode([CHAIN, 0, 0, 0, 0, b"", 0, b"", [], []]).hex(), "legacy (EIP-155) and EIP-1559"),
    ("0x01" + rlp.encode([CHAIN, 0, 0, 0, b"", 0, b"", []]).hex(), "legacy (EIP-155) and EIP-1559"),
    ("0x" + rlp.encode([0, 10**9, 21000, b"\xab" * 20, 0, b""]).hex(), "EIP-155"),    # pre-EIP-155 legacy
    ("0x" + rlp.encode([0, 10**9, 21000, b"\xab" * 20, 0, b"", 0, 0, 0]).hex(), "chain id"),
    ("0x" + b"\x19Ethereum Signed Message:\n4abcd".hex(), "legacy (EIP-155) and EIP-1559"),
])
def test_only_transactions_are_signed(ticket, unsigned, why):
    code, body = post(ticket["url"], ticket["token"], {"account": "gas", "tx": unsigned})
    assert code == 403 and why in body["error"], body


def test_policy_limits(signer, ticket, monkeypatch):
    from iceberg_engine import cloud_signer
    url, tok = ticket["url"], ticket["token"]
    assert "chain 1 " in post(url, tok, {"account": "gas", "tx": unsigned_legacy(_legacy(chainId=1))})[1]["error"]
    assert "gwei" in post(url, tok, {"account": "gas", "tx": unsigned_legacy(_legacy(gasPrice=10**12))})[1]["error"]
    assert "gas limit" in post(url, tok, {"account": "gas", "tx": unsigned_1559(_eip1559(gas=10**8))})[1]["error"]
    # the value budget is per account and adds up
    half = cloud_signer.VALUE_BUDGET_WEI // 2
    assert post(url, tok, {"account": "gas", "tx": unsigned_legacy(_legacy(value=half))})[0] == 200
    assert post(url, tok, {"account": "gas", "tx": unsigned_legacy(_legacy(value=half))})[0] == 200
    code, body = post(url, tok, {"account": "gas", "tx": unsigned_legacy(_legacy(value=1))})
    assert code == 403 and "at most" in body["error"]
    assert post(url, tok, {"account": "relay", "tx": unsigned_legacy(_legacy(value=1))})[0] == 200
    # the first chain signed for pins the ticket (both are allowed chains)
    code, body = post(url, tok, {"account": "relay", "tx": unsigned_legacy(_legacy(chainId=11155111))})
    assert code == 403 and "chain 31337" in body["error"]


def test_ticket_chain_given_at_open(signer):
    t = signer.open({"gas": to_bytes(hexstr=KEY)}, chain_id=11155111)
    code, body = post(t["url"], t["token"], {"account": "gas", "tx": unsigned_legacy(_legacy())})
    assert code == 403 and "chain 11155111" in body["error"]
    assert post(t["url"], t["token"], {"account": "relay", "tx": unsigned_legacy(_legacy(chainId=11155111))})[0] == 403
    from iceberg_engine import cloud_signer
    with pytest.raises(cloud_signer.Refused):
        signer.open({"gas": to_bytes(hexstr=KEY)}, chain_id=1)


def test_requests_that_are_not_from_a_device_process(signer, ticket):
    url, tok = ticket["url"], ticket["token"]
    body = {"account": "gas", "tx": unsigned_legacy(_legacy())}
    assert post(url, None, body)[0] == 401
    assert post(url, "A" * 43, body)[0] == 401
    assert post(url, tok, body, headers={"Origin": "http://evil.example"})[0] == 403     # a browser page
    assert post(url, tok, body, host="evil.example:80")[0] == 421                          # DNS rebinding
    assert post(url, tok, b"not json")[0] == 400
    assert post(url, tok, {"account": "gas", "tx": "12"})[0] == 400


def test_close_wipes_and_ends(signer, ticket):
    held = signer._tickets[ticket["token"]].keys["gas"]
    assert post(ticket["url"], ticket["token"], {"account": "gas", "tx": unsigned_legacy(_legacy())})[0] == 200
    assert signer.close(ticket["token"]) == {"signed": 1, "sent_wei": {"gas": "0"}}
    assert held == bytearray(32) and signer.close(ticket["token"]) is None
    assert post(ticket["url"], ticket["token"], {"account": "gas", "tx": unsigned_legacy(_legacy())})[0] == 401


def test_tickets_expire_and_are_limited(signer, monkeypatch):
    from iceberg_engine import cloud_signer
    t = signer.open({"gas": to_bytes(hexstr=KEY)})
    monkeypatch.setattr(cloud_signer, "TICKET_MAX_S", -1)
    assert post(t["url"], t["token"], {"account": "gas", "tx": unsigned_legacy(_legacy())})[0] == 401
    monkeypatch.setattr(cloud_signer, "TICKET_MAX_S", 3600)
    monkeypatch.setattr(cloud_signer, "MAX_OPEN_TICKETS", 2)
    signer.open({"gas": to_bytes(hexstr=KEY)})
    signer.open({"gas": to_bytes(hexstr=KEY)})
    with pytest.raises(cloud_signer.Refused):
        signer.open({"gas": to_bytes(hexstr=KEY)})
