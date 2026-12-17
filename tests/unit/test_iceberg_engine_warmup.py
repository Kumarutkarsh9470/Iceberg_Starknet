"""warmup: a wallet login watches the wallet and its session key in the local RPC Handler, queues the wallet's
storage and runs the same neutral reads of every registry contract for any wallet; a keeper warms a restarted handler
again. Fake handler on loopback; the real one is never reached."""

# TUNABLE PARAMETERS
CHAIN = 11155111

import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from iceberg_engine import warmup
from policy_wallet import abi, assets, config

WALLET, SESSION = "0x" + "aa" * 20, "0x" + "5e" * 20
WETH = assets.Token("WETH", "0x" + "e0" * 20, 18)
USDC = assets.Token("USDC", "0x" + "c0" * 20, 6)
DAI = assets.Token("DAI", "0x" + "d0" * 20, 18)
LEND = assets.Lending(pool="0x" + "a1" * 20, oracle="0x" + "a2" * 20, weth=assets.Token("WETH", "0x" + "a3" * 20, 18),
                      borrow={"USDC": assets.Token("USDC", "0x" + "a4" * 20, 6)}, faucet=None)
REG = assets.Registry(CHAIN, {"WETH": WETH, "USDC": USDC, "DAI": DAI}, router="0x" + "f1" * 20,
                      quoter="0x" + "f2" * 20, fee=3000, lending=LEND)


def _answer(method, state):
    if method == "eth_chainId":
        return hex(CHAIN)
    if method == "crawler_walletStatus":
        return {"instance": state["instance"]} if state["instance"] else {}
    if method == "crawler_prefetch":
        return {"block": 1, "results": [{"storage_queued": True}]}
    return "0x" + "00" * 32


@contextmanager
def handler(instance="a1"):
    seen = _Seen()
    state = {"instance": instance}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            wallet = self.headers.get("X-Iceberg-Wallet")
            items = body if isinstance(body, list) else [body]
            seen.extend((x["method"], x["params"], wallet) for x in items)
            out = [{"jsonrpc": "2.0", "id": x["id"], "result": _answer(x["method"], state)} for x in items]
            data = json.dumps(out if isinstance(body, list) else out[0]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, args=(0.02,))
        worker.start()
        try:
            seen.state = state
            yield f"http://127.0.0.1:{server.server_port}/rpc", seen
        finally:
            server.shutdown()
            worker.join()


class _Seen(list):
    state: dict = {}


def _targets(reads):
    return {(call[0]["to"], call[0]["data"][:10]) for _, call in reads}


def test_every_registry_contract_is_read_and_no_read_names_a_wallet():
    reads = warmup.public_reads(REG)
    sel = {n: abi.encode_call(n, *a)[:10] for n, a in [("totalSupply", ()), ("getReserveData", (WETH.address,)),
                                                        ("getAssetPrice", (WETH.address,))]}
    quote = abi.encode_call("quoteExactInputSingle", (WETH.address, USDC.address, 1, 3000, 0))[:10]
    assert _targets(reads) == {(t.address, sel["totalSupply"]) for t in (WETH, USDC, DAI)} | \
        {(REG.quoter, quote)} | \
        {(LEND.pool, sel["getReserveData"]), (LEND.oracle, sel["getAssetPrice"])}
    assert len([1 for _, c in reads if c[0]["to"] == REG.quoter]) == 2        # WETH->USDC and WETH->DAI
    assert len([1 for _, c in reads if c[0]["to"] == LEND.pool]) == 2         # the WETH and USDC reserves
    text = json.dumps(reads).lower()
    assert WALLET[2:] not in text and SESSION[2:] not in text
    assert all("from" not in c[0] for _, c in reads)


def test_the_same_reads_for_any_wallet():
    assert warmup.public_reads(REG) == warmup.public_reads(REG)


def test_run_watches_the_wallet_and_session_key_as_that_wallet(monkeypatch):
    monkeypatch.setitem(assets._CACHE, CHAIN, REG)
    with handler() as (url, seen):
        out = warmup.run(url, "w1", WALLET, SESSION)
    watches = [(p, w) for m, p, w in seen if m == "crawler_watchAddress"]
    assert watches == [([WALLET], "w1"), ([SESSION], "w1")]
    # The wallet's whole storage is queued (exact slots, none named here); never the session key's.
    assert [(p, w) for m, p, w in seen if m == "crawler_prefetch"] == [([[WALLET], {"storage": True}], "w1")]
    assert out == {"watched": 2, "storage": 1, "reads": len(warmup.public_reads(REG))}
    assert [m for m, _, _ in seen if m == "eth_call"] and not [m for m, _, _ in seen if m.startswith("eth_send")]


def test_only_the_local_handler_is_warmed_and_only_once(monkeypatch):
    started = []
    monkeypatch.delenv("ICEBERG_NO_HANDLER_WARMUP")
    monkeypatch.setattr(warmup.threading, "Thread",
                        lambda target, args, **k: type("T", (), {"start": lambda self: started.append(args)})())
    monkeypatch.setattr(warmup, "_DONE", set())
    monkeypatch.setattr(config, "rpc_url", lambda: "https://provider.example/v2/key")
    assert not warmup.start("w1", WALLET, SESSION)
    monkeypatch.setattr(config, "rpc_url", lambda: config.LOCAL_RPC_HANDLER_URL)
    assert warmup.start("w1", WALLET, SESSION) and not warmup.start("w1", WALLET, SESSION)
    assert len(started) == 1


def test_tests_never_warm_the_running_handler(monkeypatch):
    monkeypatch.setattr(config, "rpc_url", lambda: config.LOCAL_RPC_HANDLER_URL)
    monkeypatch.setattr(warmup, "_DONE", set())
    assert not warmup.start("w1", WALLET, SESSION)


@pytest.fixture
def fresh(monkeypatch):
    monkeypatch.setitem(assets._CACHE, CHAIN, REG)
    monkeypatch.setattr(warmup, "_PUBLIC", {})
    monkeypatch.setattr(warmup, "_DONE", set())
    monkeypatch.setattr(warmup, "_STOP", {})


def test_the_neutral_reads_run_once_per_handler_process(fresh):
    n = len(warmup.public_reads(REG))
    with handler() as (url, seen):
        assert warmup.run(url, "w1", WALLET, SESSION, handler="a1")["reads"] == n
        assert warmup.run(url, "w2", "0x" + "bb" * 20, None, handler="a1")["reads"] == 0, "same handler: not again"
        assert warmup.run(url, "w2", "0x" + "bb" * 20, None, handler="b2")["reads"] == n, "restarted handler"
    assert len([m for m, _, _ in seen if m == "eth_call"]) == 2 * n


def test_a_registry_change_runs_the_neutral_reads_again(fresh, monkeypatch):
    with handler() as (url, seen):
        warmup.run(url, "w1", WALLET, SESSION, handler="a1")
        assert warmup.run_public_if_changed(url, "w1", "a1") == 0
        moved = assets.Registry(CHAIN, {"WETH": WETH, "USDC": USDC}, router=REG.router, quoter=REG.quoter, fee=500,
                                lending=LEND)
        monkeypatch.setitem(assets._CACHE, CHAIN, moved)
        assert warmup.run_public_if_changed(url, "w1", "a1") == len(warmup.public_reads(moved))
        assert warmup.run_public_if_changed(url, "w1", "a1") == 0


def _wait_for(predicate, timeout=5.0):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_the_keeper_warms_a_restarted_handler_again_and_stops_with_the_wallet(fresh, monkeypatch):
    active = {"pid": "w1"}
    monkeypatch.setattr(config, "active_profile", lambda: active["pid"])
    with handler(instance="a1") as (url, seen):
        stop = threading.Event()
        keeper = threading.Thread(target=warmup.keep, args=(url, "w1", WALLET, SESSION, stop, 0.05))
        keeper.start()
        watches = lambda: len([m for m, _, _ in seen if m == "crawler_watchAddress"])   # noqa: E731
        assert _wait_for(lambda: watches() == 2)
        time.sleep(0.3)
        assert watches() == 2, "the same handler is not warmed twice"
        seen.state["instance"] = "b2"          # the handler restarted
        assert _wait_for(lambda: watches() == 4)
        active["pid"] = "w2"                   # another wallet logged in: this keeper ends
        keeper.join(timeout=5)
        assert not keeper.is_alive()
        stop.set()
    assert not [m for m, _, _ in seen if m == "crawler_unwatchAddress"], "the previous wallet stays watched"


def test_the_keeper_backs_off_and_keeps_to_its_quota(fresh, monkeypatch):
    monkeypatch.setattr(config, "active_profile", lambda: "w1")
    monkeypatch.setattr(warmup, "MAX_WARMUPS_PER_HOUR", 2)
    with handler(instance="a1") as (url, seen):
        stop = threading.Event()
        keeper = threading.Thread(target=warmup.keep, args=(url, "w1", WALLET, SESSION, stop, 0.02))
        keeper.start()
        for i in range(6):                     # a handler that restarts all the time
            seen.state["instance"] = f"i{i}"
            time.sleep(0.08)
        stop.set()
        keeper.join(timeout=5)
    assert len([m for m, _, _ in seen if m == "crawler_watchAddress"]) == 2 * 2, "two warm-ups in the hour"
    # A handler that cannot say which process it is (unreachable or old): no warm-up, a backed-off retry.
    monkeypatch.setattr(warmup, "BACKOFF_S", (0.05,))
    with handler(instance=None) as (url, seen):
        stop = threading.Event()
        keeper = threading.Thread(target=warmup.keep, args=(url, "w1", WALLET, SESSION, stop, 0.01))
        keeper.start()
        time.sleep(0.3)
        stop.set()
        keeper.join(timeout=5)
    assert not [m for m, _, _ in seen if m == "crawler_watchAddress"]
    assert 2 <= len([m for m, _, _ in seen if m == "crawler_walletStatus"]) <= 8


def test_a_new_login_stops_the_previous_wallets_keeper_and_logout_stops_all(fresh, monkeypatch):
    monkeypatch.delenv("ICEBERG_NO_HANDLER_WARMUP")
    monkeypatch.setattr(config, "rpc_url", lambda: config.LOCAL_RPC_HANDLER_URL)
    monkeypatch.setattr(warmup.threading, "Thread",
                        lambda target, args, **k: type("T", (), {"start": lambda self: None})())
    assert warmup.start("w1", WALLET, SESSION)
    first = warmup._STOP[(config.LOCAL_RPC_HANDLER_URL, "w1")]
    assert warmup.start("w2", "0x" + "bb" * 20, None)
    assert first.is_set() and list(warmup._STOP) == [(config.LOCAL_RPC_HANDLER_URL, "w2")]
    warmup.stop()
    assert not warmup._STOP and not warmup._DONE
    assert warmup.start("w1", WALLET, SESSION), "after logout the wallet is warmed again at its next login"
