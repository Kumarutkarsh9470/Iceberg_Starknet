# TUNABLE PARAMETERS
WARM_TIMEOUT_S = 30.0           # per request; the warm-up runs in the background and nothing waits for it
QUOTE_AMOUNT = 10 ** 15         # 0.001 WETH: the amount in each neutral swap quote
RECHECK_S = 300.0               # how often a logged-in wallet's keeper asks the handler whether it restarted
BACKOFF_S = (60.0, 120.0, 300.0, 900.0, 1800.0)   # waits after 1, 2, ... failed warm-ups in a row
MAX_WARMUPS_PER_HOUR = 6        # warm-ups of one wallet at one handler per hour, restarts included

"""Warms the local RPC Handler for a wallet that just logged in (Faults.md 3.3; RPC spec 3.3), so its first action
does not wait for state the handler has not fetched yet, and does not have to send the provider the full call.

1. Watches the PolicyWallet and its session key (crawler_watchAddress, sent as that wallet's work: X-Iceberg-Wallet,
   so the handler fetches them on that wallet's own Tor circuit). The handler then keeps them current from each
   block's access list. The watch list is saved by the handler; a second watch changes nothing.
2. Queues the PolicyWallet's complete storage (crawler_prefetch with "storage": the handler acquires every slot of
   the contract, bounded, over SNAP or the proof endpoints). So the pause, session, allow-list and limit checks of
   the first action are answered locally, slot by slot exactly, without naming any slot here.
3. Neutral reads of EVERY contract in the chain's registry: each token's totalSupply, a WETH->token quote per token,
   and every Aave reserve and price. They carry no wallet address and are the same for every wallet, so they reveal
   nothing about which tokens or protocols this wallet uses (they go on the wallet's circuit like its other reads).
   Running them makes the handler fetch the code and the shared storage (pool state, reserve data) that real actions
   read. They run once per handler process and registry, whichever wallet logs in first.

The warm-up has a lifecycle (a keeper thread per logged-in wallet):
- the handler says which process it is (crawler_walletStatus "instance", answered without contacting anyone); when
  that changes (a restart), the warm-up runs again;
- the registry is compared on each check, and a change (another route or market) runs the neutral reads again;
- a failed warm-up is retried after BACKOFF_S, and at most MAX_WARMUPS_PER_HOUR run per wallet and handler;
- logging out or logging in to another wallet stops the keeper. The previous wallet stays watched: a watch costs no
  network traffic (it is kept current from block access lists) and keeps that wallet's payment history covered in
  the handler (RPC spec 4.2), which an unwatch would break.

Only when the app's RPC is the local handler (another RPC keeps no state). Not at all with ICEBERG_NO_HANDLER_WARMUP
set (the tests: they must never reach the developer's running handler).

What leaves this computer: the handler fetches the watched accounts and the wallet's storage from SNAP peers or the
proof endpoints, as it would at the wallet's first action anyway; a neutral read it cannot answer yet goes to the
provider in full, showing only that an Iceberg app started.
"""

import collections
import hashlib
import json
import os
import threading
import time

_LOCK = threading.Lock()
_DONE: set[tuple] = set()                    # (rpc url, wallet id) with a keeper
_STOP: dict[tuple, threading.Event] = {}     # (rpc url, wallet id) -> its keeper's stop signal
_PUBLIC: dict[str, tuple] = {}               # rpc url -> (handler instance, registry digest) of the last neutral reads


def start(pid: str, wallet: str | None, session: str | None) -> bool:
    """Starts this wallet's keeper in a background thread (it warms the handler at once, then keeps it warm); False
    when it is not run (another RPC, already running). Keepers of other wallets at this handler stop."""
    if os.environ.get("ICEBERG_NO_HANDLER_WARMUP"):
        return False
    from policy_wallet import config
    url = config.rpc_url()
    if url.rstrip("/") != config.LOCAL_RPC_HANDLER_URL.rstrip("/"):
        return False
    with _LOCK:
        if (url, pid) in _DONE:
            return False
        for key in [key for key in _STOP if key[0] == url and key[1] != pid]:
            _STOP.pop(key).set()
            _DONE.discard(key)   # warmed again at that wallet's next login
        _DONE.add((url, pid))
        stop = _STOP[(url, pid)] = threading.Event()
    threading.Thread(target=keep, args=(url, pid, wallet, session, stop), name="handler-warmup", daemon=True).start()
    return True


def stop(pid: str | None = None) -> None:
    """Stops the keeper of `pid` (every keeper when None): logout, or another wallet logged in."""
    with _LOCK:
        for key in [key for key in _STOP if pid is None or key[1] == pid]:
            _STOP.pop(key).set()
            _DONE.discard(key)


def public_reads(reg) -> list[tuple[str, list]]:
    """The neutral eth_calls for one registry: the same list for every wallet."""
    from policy_wallet.rpc import Rpc
    reads = [Rpc.read_req(t.address, "totalSupply") for t in reg.tokens.values()]
    weth = reg.weth
    if reg.quoter and weth is not None:
        reads += [Rpc.read_req(reg.quoter, "quoteExactInputSingle", (weth.address, t.address, QUOTE_AMOUNT, reg.fee, 0))
                  for t in reg.tokens.values() if t.address.lower() != weth.address.lower()]
    lend = reg.lending
    if lend is not None:
        for t in [lend.weth, *lend.borrow.values()]:
            reads += [Rpc.read_req(lend.pool, "getReserveData", t.address),
                      Rpc.read_req(lend.oracle, "getAssetPrice", t.address)]
    return reads


def _digest(reads: list) -> str:
    return hashlib.sha256(json.dumps(reads, sort_keys=True).encode()).hexdigest()


def instance(r) -> str | None:
    """Which handler process answers (crawler_walletStatus; it contacts nobody); None if it cannot say."""
    from policy_wallet import rpc as rpcm
    try:
        status = r.call("crawler_walletStatus", [])
    except (rpcm.RpcError, ValueError, OSError):
        return None
    value = status.get("instance") if isinstance(status, dict) else None
    return value if isinstance(value, str) and value else None


def run(url: str, pid: str, wallet: str | None, session: str | None, handler: str | None = None) -> dict:
    """One warm-up (synchronous). Every failure is ignored here: it is only an optimisation; the result says what
    was done. `handler`: the handler instance it was run for, so the neutral reads run once per instance."""
    from policy_wallet import assets
    from policy_wallet import rpc as rpcm
    out = {"watched": 0, "storage": 0, "reads": 0}
    r = rpcm.Rpc(url, timeout=WARM_TIMEOUT_S, retry=False, wallet=pid)
    try:
        for address in (wallet, session):
            if address:
                try:
                    r.call("crawler_watchAddress", [address])
                    out["watched"] += 1
                except (rpcm.RpcError, ValueError, OSError):
                    pass
        if wallet:
            try:
                answer = r.call("crawler_prefetch", [[wallet], {"storage": True}])
                results = answer.get("results") if isinstance(answer, dict) else None
                out["storage"] = sum(1 for it in results or [] if isinstance(it, dict) and it.get("storage_queued"))
            except (rpcm.RpcError, ValueError, OSError):
                pass
        try:
            reg = assets.for_chain(r.chain_id())
            reads = public_reads(reg) if reg is not None else []
            key = (handler, _digest(reads))
            with _LOCK:
                done = handler is not None and _PUBLIC.get(url) == key
            if reads and not done:
                r.batch(reads)
                out["reads"] = len(reads)
                if handler is not None:
                    with _LOCK:
                        _PUBLIC[url] = key
        except (rpcm.RpcError, ValueError, OSError):
            pass
    finally:
        r.close()
    return out


def keep(url: str, pid: str, wallet: str | None, session: str | None, stop: threading.Event,
         recheck_s: float | None = None) -> None:
    """The keeper of one logged-in wallet: warms the handler, then checks every RECHECK_S whether it restarted (or
    the registry changed) and warms it again, with backoff after failures and an hourly quota. Ends when `stop` is
    set or another wallet becomes active."""
    from policy_wallet import config
    from policy_wallet import rpc as rpcm
    recheck = RECHECK_S if recheck_s is None else recheck_s
    warmed_for, failures = None, 0
    runs: collections.deque = collections.deque()
    wanted = sum(1 for address in (wallet, session) if address)
    try:
        while not stop.is_set() and config.active_profile() == pid:
            r = rpcm.Rpc(url, timeout=WARM_TIMEOUT_S, retry=False, wallet=pid)
            try:
                handler = instance(r)
            finally:
                r.close()
            now = time.monotonic()
            while runs and now - runs[0] > 3600:
                runs.popleft()
            wait = recheck
            if handler is None:
                # Not reachable (or too old to say): keep trying, backing off.
                failures += 1
                wait = BACKOFF_S[min(failures, len(BACKOFF_S)) - 1]
            elif len(runs) >= MAX_WARMUPS_PER_HOUR:
                pass
            elif handler != warmed_for:
                runs.append(now)
                out = run(url, pid, wallet, session, handler)
                if out["watched"] == wanted:
                    warmed_for, failures = handler, 0
                else:
                    failures += 1
                    wait = BACKOFF_S[min(failures, len(BACKOFF_S)) - 1]
            else:
                # Same handler: only a registry change (route, market) needs the neutral reads again.
                run_public_if_changed(url, pid, handler)
            stop.wait(wait)
    finally:
        with _LOCK:
            if _STOP.get((url, pid)) is stop:
                _STOP.pop((url, pid), None)
                _DONE.discard((url, pid))


def run_public_if_changed(url: str, pid: str, handler: str) -> int:
    """Runs the neutral reads again when the registry differs from the one last read at this handler instance."""
    from policy_wallet import assets
    from policy_wallet import rpc as rpcm
    r = rpcm.Rpc(url, timeout=WARM_TIMEOUT_S, retry=False, wallet=pid)
    try:
        reg = assets.for_chain(r.chain_id())
        reads = public_reads(reg) if reg is not None else []
        key = (handler, _digest(reads))
        with _LOCK:
            if not reads or _PUBLIC.get(url) == key:
                return 0
        r.batch(reads)
        with _LOCK:
            _PUBLIC[url] = key
        return len(reads)
    except (rpcm.RpcError, ValueError, OSError):
        return 0
    finally:
        r.close()
