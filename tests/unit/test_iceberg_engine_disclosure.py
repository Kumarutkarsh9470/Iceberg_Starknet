"""What leaves this computer, and to whom (iceberg_engine.disclosure): the approval card's list, the list under the
transaction hash, and the "who sees these reads" lines. No chain and no RPC Handler: routes are given as data."""

# TUNABLE PARAMETERS
PASSWORD = "correct horse battery"
WALLET, KEY, BOB = "0x" + "aa" * 20, "0x" + "bb" * 20, "0x" + "cc" * 20
CONTACT_NAME = "Bob Secretname"           # typed by the user: must never appear in what is said to go out
PROVIDER = "ethereum-sepolia-rpc.publicnode.com"
PROOFS = ["rpc.sepolia.ethpandaops.io", "api.zan.top", PROVIDER]

import pytest

from iceberg_engine import disclosure
from tests.unit.test_iceberg_engine_payments import call, pay  # noqa: F401 - fixture


def handler(mode="tor", ready=2, broadcast=True, provider=PROVIDER, reachable=True, proofs=PROOFS):
    st = {"reachable": reachable, "fallback_provider": provider, "egress": {"mode": mode, "direct_provider_requests": 0},
          "broadcast": {"ready": ready, "direct_broadcasts": 0} if broadcast else None, "proof_endpoints": proofs}
    return {"handler": True, "host": "127.0.0.1", "status": st}


def preview(call_, action="policy_wallet_send"):
    return {"action": action, "payload": {"wallet": WALLET, "sessionKey": KEY, "call": call_}}


SEND = {"function": "execute", "to": BOB, "valueWei": str(10 ** 15), "recipientName": CONTACT_NAME}


def text(items):
    return " | ".join(f"{i['who']}: {i['what']}" for i in items)


def test_a_payment_lists_what_becomes_public_and_who_gets_the_transaction():
    out = disclosure.payment(preview(SEND), handler())
    assert out[0]["who"] == disclosure.PUBLIC
    for fact in (WALLET, KEY, BOB, "0.001 ETH"):
        assert fact in out[0]["what"]
    assert out[1]["who"] == disclosure.PEERS and "Tor session (2 ready" in out[1]["what"]
    assert "directly" in out[1]["what"]                       # the fallback is said, not hidden
    assert out[2]["who"] == ", ".join(PROOFS) and "first time" in out[2]["what"] and "over Tor" in out[2]["what"]
    assert out[3]["who"] == PROVIDER and "over Tor" in out[3]["what"]
    assert CONTACT_NAME not in text(out)                      # the address book name stays on this computer


@pytest.mark.parametrize("route, expect", [
    (handler(broadcast=False), "directly from this computer"),
    (handler(ready=0), "No Tor session is ready now"),
    (handler(reachable=False), "route of this transaction is unknown"),
])
def test_the_broadcast_line_follows_the_handler_state(route, expect):
    assert expect in text(disclosure.payment(preview(SEND), route))


@pytest.mark.parametrize("mode, expect", [("direct", "sees this computer's IP"), ("off", "Tor is off"),
                                          ("blocked", "such reads fail"), ("starting", "once Tor has started")])
def test_the_provider_line_follows_the_egress_mode(mode, expect):
    assert expect in text(disclosure.reads(handler(mode=mode)))


def test_no_provider_line_without_a_fallback_provider():
    assert [i["who"] for i in disclosure.reads(handler(provider=None, proofs=[]))] == ["This computer"]


def test_another_rpc_gets_everything_with_the_ip():
    out = disclosure.payment(preview(SEND), {"handler": False, "host": "sepolia.infura.io", "status": None})
    assert out[-1]["who"] == "sepolia.infura.io" and "IP" in out[-1]["what"] and "API key" in out[-1]["what"]
    assert disclosure.reads({"handler": False, "host": "sepolia.infura.io", "status": None})[0]["who"] == "sepolia.infura.io"


def test_private_payment_says_the_recipient_is_not_public():
    vault = {"function": "depositToVault", "vault": "0x" + "dd" * 20, "amountWei": str(2 * 10 ** 16), "notes": 2,
             "recipientName": CONTACT_NAME}
    out = text(disclosure.payment(preview(vault, "policy_wallet_private_send"), handler()))
    assert "0.02 ETH" in out and "in 2 transactions" in out and "Not public: who it is for" in out
    assert CONTACT_NAME not in out


def test_mint_says_image_name_and_description_are_public():
    mint = {"function": "mint", "collection": "0x" + "ee" * 20, "owner": BOB, "tokenId": 3}
    assert "image, name and description" in disclosure.payment(preview(mint, "policy_wallet_mint_nft"), handler())[0]["what"]


def test_an_address_book_edit_sends_nothing():
    out = disclosure.payment({"action": "policy_wallet_save_contact", "payload": {}}, handler())
    assert out == [{"who": "Nobody", "what": "the address book is a file on this computer: nothing is signed or sent"}]


def test_route_never_reaches_the_handler_in_tests(monkeypatch):
    from iceberg_engine import admin
    monkeypatch.setattr(admin, "_crawler_status", lambda url: pytest.fail("reached the RPC Handler"))
    r = disclosure.route(force=True)
    assert r["status"] in (None, {"reachable": False})


def test_the_flow_carries_the_list_before_and_after_sending(pay, monkeypatch):
    engine, payments, *_ = pay
    monkeypatch.setattr(disclosure, "route", lambda force=False: handler())
    payments._P.flow = None
    from tests.unit.test_policy_wallet.test_agent_side import _start, make_flow
    app, _, _ = make_flow(payments._P.signer)
    state, config = _start(app)
    flow = payments.hold(app, config, state["__interrupt__"][0].value, "r-disclose")
    assert flow["disclosure"] and flow["disclosure_after"] is None                 # shown before the password
    out = call(engine, "pw.approve", flow=flow["id"], digest=flow["preview"]["digest"], acknowledged=[], password=PASSWORD)
    assert out["flow"]["result"]["status"] == "sent" and out["flow"]["disclosure_after"] == out["flow"]["disclosure"]


def test_a_declined_payment_has_no_list_after(pay, monkeypatch):
    engine, payments, *_ = pay
    monkeypatch.setattr(disclosure, "route", lambda force=False: handler())
    out = call(engine, "pw.decline", flow=payments._P.flow["id"])
    assert out["flow"]["result"]["status"] == "declined" and out["flow"]["disclosure_after"] is None


# ---------------------------------------------------------------- the requests one payment made

def req(method, about, source):
    return {"method": method, "about": about, "source": source}


def test_requests_are_listed_under_who_received_them():
    items = [req("eth_getBalance", WALLET, "provider"), req("eth_getBalance", WALLET, "provider"),
             req("eth_call", f"limits() on {WALLET}", "verified"), req("eth_getCode", WALLET, "provisional"),
             req("eth_sendRawTransaction", "the signed transaction", "provider"), req("eth_chainId", "", None)]
    out = disclosure.requests(items, handler())
    balance, broadcast = disclosure.WHY_METHOD["eth_getBalance"], disclosure.WHY_METHOD["eth_sendRawTransaction"]
    assert out[0] == {"who": PROVIDER, "what": f"eth_getBalance {WALLET} (x2)", "why": balance}
    assert out[1] == {"who": disclosure.PEERS, "what": "eth_sendRawTransaction the signed transaction", "why": broadcast}
    # The verified read and the provisional read are counted apart: a provisional block is not verified (RPC spec 6).
    assert out[2]["who"] == "This computer" and out[2]["what"].startswith("1 read answered") and "verified" in out[2]["what"]
    assert out[3]["who"] == "This computer" and "provisional block" in out[3]["what"]
    assert "not counted as verified" in out[3]["what"]
    assert out[4]["who"] == "Not checked here" and out[4]["what"].startswith("2 answers came from " + PROVIDER)
    assert out[5]["who"] == "Unknown" and out[5]["what"].startswith("1 read ") and PROVIDER in out[5]["what"]
    assert len(out) == 6


def test_a_handler_that_labels_nothing_is_named_as_the_reason():
    out = disclosure.requests([req("eth_getBalance", WALLET, None)] * 3, handler())
    assert out == [{"who": "Unknown", "what": "3 reads with no answer source (this RPC Handler build does not label its "
                                              f"answers; rebuild it): each may have gone to {PROVIDER}"}]


def test_without_the_handler_every_request_went_to_the_configured_rpc():
    r = {"handler": False, "host": "rpc.example", "status": None}
    out = disclosure.requests([req("eth_getBalance", WALLET, "remote"), req("eth_sendRawTransaction", "x", "remote")], r)
    assert [i["who"] for i in out] == ["rpc.example", "rpc.example"]
    assert disclosure.requests([], r) == []


def test_the_session_key_is_shown_as_an_address_not_a_secret():
    out = disclosure.payment(preview(SEND), handler())
    assert f"session-key address {KEY}" in out[0]["what"]


def test_the_flow_and_the_saved_record_carry_the_requests(pay, monkeypatch):
    engine, payments, *_ = pay
    monkeypatch.setattr(disclosure, "route", lambda force=False: handler())
    payments._P.flow = None
    from tests.unit.test_policy_wallet.test_agent_side import _start, make_flow
    app, _, _ = make_flow(payments._P.signer)
    state, config = _start(app)
    saved = []
    made = [req("eth_getBalance", WALLET, "provider")]
    flow = payments.hold(app, config, state["__interrupt__"][0].value, "r-req",
                         lambda res, egress=None: saved.append(egress) or "runs/r.json", made)
    assert {"who": PROVIDER, "what": f"eth_getBalance {WALLET}",
            "why": disclosure.WHY_METHOD["eth_getBalance"]} in flow["requests"]   # on the card, before signing
    call(engine, "pw.decline", flow=flow["id"])
    assert saved[0]["requests"] == flow["requests"] and saved[0]["disclosure"] == flow["disclosure"]


def test_each_request_says_why_it_was_needed():
    items = [req("eth_getTransactionCount", KEY, "provider"),
             {**req("eth_call", f"remainingToday() on {WALLET}", "provider"), "fn": "remainingToday"},
             {**req("eth_call", f"execute() on {WALLET}", "provider"), "fn": "execute"},
             req("eth_call", "call to 0x" + "dd" * 20, "provider"), req("eth_madeUp", "", "provider")]
    out = disclosure.requests(items, handler())
    assert "nonce" in out[0]["why"] and "daily ETH limit" in out[1]["why"] and "dry run" in out[2]["why"]
    assert "another contract" in out[3]["why"] and "why" not in out[4]        # unknown method: no guess


# ---------------------------------------------------------------- proof endpoints (checked answers, third parties)

def test_the_proof_endpoints_are_named_where_reads_and_payments_are_described():
    for items in (disclosure.reads(handler()), disclosure.payment(preview(SEND), handler())):
        line = next(i for i in items if i["who"] == ", ".join(PROOFS))
        assert "address of an account read for the first time" in line["what"] and "over Tor" in line["what"]
    assert "sees this computer's IP" in text(disclosure.reads(handler(mode="direct")))


def test_reads_counted_as_local_say_a_first_read_may_have_reached_the_proof_endpoints():
    out = disclosure.requests([req("eth_getBalance", WALLET, "verified")], handler())
    assert out[0]["who"] == "This computer" and ", ".join(PROOFS) in out[0]["what"]
    alone = disclosure.requests([req("eth_getBalance", WALLET, "verified")], handler(proofs=[]))
    assert "first time" not in alone[0]["what"]                             # a profile without proof endpoints


def test_a_handler_that_does_not_report_its_proof_endpoints_is_not_taken_to_have_none():
    line = next(i for i in disclosure.reads(handler(proofs=None)) if "proof endpoints" in i["who"])
    assert "does not name them" in line["who"]


# ---------------------------------------------------------------- per-request provenance (RPC spec finding 5)

def prov(label, *, keys=False, verification=None, anchor="authenticated"):
    return {"label": label, "verification": verification or ("provider_trusted" if label == "provider" else "verified"),
            "anchor": anchor, "disclosed": {"walletKeys": keys, "fullRequest": label == "provider", "fullCalldata": False}}


def test_with_records_a_proven_read_is_listed_under_the_proof_endpoints_and_the_hedge_goes():
    items = [{**req("eth_getBalance", WALLET, "verified"), "provenance": prov("verified", keys=True)},
             {**req("eth_getCode", WALLET, "verified"), "provenance": prov("verified")}]
    out = disclosure.requests(items, handler())
    assert out[0]["who"] == ", ".join(PROOFS) and out[0]["what"].startswith(f"eth_getBalance {WALLET} (proven there")
    assert out[1]["who"] == "This computer" and out[1]["what"].startswith("2 reads answered")
    assert "may have been fetched" not in out[1]["what"]          # exact now: no hedge
    assert len(out) == 2


def test_a_provider_answer_checked_against_a_proof_is_not_called_unchecked():
    checked = {**req("eth_call", f"limits() on {WALLET}", "provider"), "provenance": prov("provider", verification="partially_verified")}
    trusted = {**req("eth_call", f"limits() on {WALLET}", "provider"), "provenance": prov("provider")}
    assert "Not checked here" not in [i["who"] for i in disclosure.requests([checked], handler())]
    assert "Not checked here" in [i["who"] for i in disclosure.requests([trusted], handler())]


def test_tokens_are_exchanged_for_records_once_and_a_failure_leaves_none(monkeypatch):
    from policy_wallet import rpc
    calls = []

    class FakeRpc:
        def __init__(self, url, retry=True):
            assert rpc._recorder.get() is None            # the lookups are not requests of the payment
        def batch(self, reqs):
            calls.append(reqs)
            return [prov("verified") if p[0] == "a" * 32 else None for _, p in reqs]
        def close(self):
            pass

    monkeypatch.setattr(rpc, "Rpc", FakeRpc)
    items = [{**req("eth_getBalance", WALLET, "verified"), "token": "a" * 32},
             {**req("eth_getCode", WALLET, "verified"), "token": "b" * 32}, req("eth_chainId", "", "verified")]
    with rpc.record_requests([]):
        rpc.attach_provenance(items, url="http://127.0.0.1:8000/rpc")
    assert items[0]["provenance"]["label"] == "verified" and items[1]["provenance"] is None
    assert "token" not in items[0] and "provenance" not in items[2]
    rpc.attach_provenance(items, url="http://127.0.0.1:8000/rpc")
    assert len(calls) == 1                                        # each token read once


def test_the_opt_in_header_is_sent_only_to_the_local_handler_while_recording():
    from policy_wallet import rpc
    local, remote = rpc.Rpc("http://127.0.0.1:8000/rpc"), rpc.Rpc("https://rpc.example/key")
    assert rpc.PROVENANCE_HEADER not in local._headers()
    with rpc.record_requests([]):
        assert local._headers()[rpc.PROVENANCE_HEADER] == "1"
        assert rpc.PROVENANCE_HEADER not in remote._headers()     # a remote RPC never gets it


def test_recorded_items_keep_only_well_formed_tokens_in_request_order():
    from policy_wallet import rpc
    sink = []
    with rpc.record_requests(sink):
        rpc._record([{"method": "eth_getBalance", "params": [WALLET]}, {"method": "crawler_walletStatus", "params": []},
                     {"method": "eth_getCode", "params": [WALLET]}], ["verified", "verified", "provider"], remote=False,
                    tokens=["c" * 32, "d" * 32, None])
    assert [i.get("token") for i in sink] == ["c" * 32, None]
    assert rpc._is_token("e" * 32) and not rpc._is_token("x" * 32) and not rpc._is_token("e" * 31)
