"""What leaves this computer, and to whom (iceberg_engine.disclosure): the approval card's list, the wallet-read line
and the per-payment request list, on Starknet. The RPC is named by its host only: a path can hold an API key."""
import pytest

from iceberg_engine import admin_starknet, disclosure

ACCOUNT = "0x00" + "aa" * 31
BOB = "0x00" + "cc" * 31


@pytest.fixture
def rpc(monkeypatch):
    def set_url(url):
        monkeypatch.setattr(admin_starknet, "_rpc_url", lambda: url)
    return set_url


def _transfer(**call):
    return {"payload": {"wallet": ACCOUNT, "recipientName": "Bob Secretname",
                        "call": {"function": "transfer", "to": BOB, "amount": 2 * 10 ** 16, "decimals": 18,
                                 "symbol": "STRK"} | call}}


def test_the_route_names_the_rpc_host_and_never_its_path(rpc):
    rpc("https://starknet-sepolia.example.org/rpc/v0_8/SECRET-API-KEY")
    assert disclosure.route() == {"host": "starknet-sepolia.example.org"}
    rpc("")
    assert disclosure.route() == {"host": None}


def test_no_rpc_chosen_means_no_read_leaves(rpc):
    rpc("")
    [line] = disclosure.reads()
    assert line["who"] == "Nobody"


def test_reads_go_to_the_rpc_host_with_this_computers_ip(rpc):
    rpc("http://127.0.0.1:9545/rpc")
    [line] = disclosure.reads()
    assert line["who"] == "127.0.0.1"
    assert "this computer's IP" in line["what"] and "API key" in line["what"]


def test_a_transfer_card_says_what_becomes_public_and_who_gets_the_transaction(rpc):
    rpc("https://rpc.example.net/v3/KEY")
    public, sent = disclosure.payment(_transfer())
    assert public["who"] == disclosure.PUBLIC
    assert ACCOUNT in public["what"] and BOB in public["what"] and "0.02 STRK" in public["what"]
    assert sent["who"] == "rpc.example.net" and "Starknet sequencer" in sent["what"]
    assert "KEY" not in str([public, sent])


def test_a_contact_name_typed_by_the_user_is_never_disclosed(rpc):
    rpc("https://rpc.example.net/")
    assert "Secretname" not in str(disclosure.payment(_transfer()))


def test_a_freeze_card_says_the_account_is_frozen(rpc):
    rpc("https://rpc.example.net/")
    public, _ = disclosure.payment({"payload": {"wallet": ACCOUNT, "call": {"function": "pause"}}})
    assert "frozen" in public["what"] and ACCOUNT in public["what"]


def test_an_unknown_call_claims_nothing_public_but_still_names_the_rpc(rpc):
    rpc("https://rpc.example.net/")
    [only] = disclosure.payment({"payload": {"wallet": ACCOUNT, "call": {"function": "upgrade"}}})
    assert only["who"] == "rpc.example.net"


def test_requests_are_folded_listed_under_the_host_and_explained():
    items = [{"method": "starknet_call", "about": ACCOUNT}] * 3 + [{"method": "starknet_getNonce", "about": ACCOUNT},
                                                                   {"method": "custom_method"}]
    lines = disclosure.requests(items, {"host": "rpc.example.net"})
    assert lines[0] == {"who": "rpc.example.net", "what": f"starknet_call {ACCOUNT} (x3)",
                        "why": disclosure.WHY_METHOD["starknet_call"]}
    assert lines[1]["what"] == f"starknet_getNonce {ACCOUNT}" and "nonce" in lines[1]["why"]
    assert lines[2] == {"who": "rpc.example.net", "what": "custom_method"}      # unknown method: no reason invented
    assert disclosure.requests([], {"host": "x"}) == []


def test_the_request_list_is_capped(monkeypatch):
    monkeypatch.setattr(disclosure, "SHOWN_REQUESTS", 2)
    lines = disclosure.requests([{"method": f"m{i}"} for i in range(5)], {"host": "h"})
    assert len(lines) == 3 and lines[-1]["what"] == "3 more requests not listed"


def test_every_explained_method_is_a_starknet_rpc_method():
    assert all(m.startswith("starknet_") for m in disclosure.WHY_METHOD)
