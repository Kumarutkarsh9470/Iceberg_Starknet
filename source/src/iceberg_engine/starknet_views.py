# TUNABLE PARAMETERS
EVENT_CHUNK = 1000                # events per starknet_getEvents page
MAX_EVENT_PAGES = 50              # pages read for one view; more is reported as incomplete
TIME_BUDGET_S = 20.0              # a view stops reading events after this long and says it is incomplete
DEPLOY_SEARCH_STEPS = 40          # starknet_getClassHashAt probes when looking for an account's deploy block
MAX_ROWS = 200                    # payments shown, newest first (payments_chain.MAX_ROWS)
MAX_QUEUED_SHOWN = 20             # newest queued owner calls the details view reads

"""Read-only views of a Starknet wallet (payments.py and admin_starknet.py call these on Starknet): the on-chain check
at session login, the account home's wallet rows, the on-chain details view and the on-chain payment history.

Every read goes through the configured RPC (admin_starknet._rpc_url) and names the wallet's own account, its tokens
and block numbers; the address book never leaves this computer. Events are read with starknet_getEvents, filtered
by the emitting contract and the event's keys, from the account's deploy block (recorded at deployment, or found by a
binary search over starknet_getClassHashAt and then recorded).

What these views trust is the RPC's answer, as every other Starknet read in this version (P6 adds checked reads).
"""

import time

from core import chain

from . import EngineError


def _sn():
    from starknet_py.hash.selector import get_selector_from_name
    from starknet_wallet import owner, profiles, tokens
    from starknet_wallet.policy import KNOWN_CHAINS, StarknetSignerPolicy, chain_id_int, from_base
    from starknet_wallet.rpc import StarknetRpcError
    return get_selector_from_name, owner, profiles, tokens, KNOWN_CHAINS, StarknetSignerPolicy, chain_id_int, \
        from_base, StarknetRpcError


def _hex(v: int) -> str:
    return f"0x{v:064x}"


def _utc(ts: int | None) -> str | None:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts)) if ts else None


def _rpc(pid: str):
    from . import admin_starknet
    return admin_starknet._rpc(pid)


def _u256(lo: int, hi: int) -> int:
    return lo + (hi << 128)


def _at(block: dict) -> dict:
    """The block id of a block the RPC sent (starknet_getBlockWithTxHashes): every read of one view names it."""
    try:
        return {"block_number": int(block["block_number"])}
    except (KeyError, TypeError, ValueError):
        raise EngineError("rpc", "The RPC sent a block without its number.") from None


# ---------------------------------------------------------------- session login

def verify_session(w: dict) -> None:
    """The wallet's session is valid locally (its signer policy) and on its account (not paused, this wallet's key,
    not expired) before a session login is allowed."""
    _, _, _, _, _, StarknetSignerPolicy, _, _, rpc_error = _sn()
    from policy_wallet import config, profiles
    from policy_wallet.signer_policy import PolicyFileError
    p = config.paths_in(profiles.folder(w["id"]))
    try:
        policy = StarknetSignerPolicy.load(p.policy)
    except (PolicyFileError, OSError, ValueError) as e:
        raise EngineError("refused", f"Signer policy cannot be read: {e}") from None
    ok, why = policy.check_expiry()
    if not ok:
        raise EngineError("refused", why)
    account = int(w["wallet"], 16)
    r = None
    try:
        r = _rpc(w["id"])
        if r.chain_id() != policy.chain_id:
            raise EngineError("refused", f"The RPC is not on {chain.active().name}, the network this wallet is on.")
        (paused,), (key, expiry) = r.views((account, "is_paused"), (account, "get_session"))
    except (rpc_error, ValueError, OSError) as e:
        raise EngineError("rpc", f"Could not verify the session on-chain: {e}") from None
    finally:
        if r is not None:
            r.close()
    if paused:
        raise EngineError("refused", "This wallet is frozen on-chain. The admin must unfreeze it first.")
    if _hex(key) != str(w.get("session_address") or "").lower():
        raise EngineError("refused", "This wallet's session key is not active on-chain. Set a new session in Admin.")
    if int(time.time()) >= expiry:
        raise EngineError("refused", "This wallet's session has expired on-chain. Renew it in Admin.")


# ---------------------------------------------------------------- the account home's wallet rows

def summary(pid: str, wallet: str) -> dict:
    """Balance, paused, and today's spending of the native asset, for one wallet row (payments.op_overview). The field
    names are the Ethereum rows' ("balance_eth" ...); `unit` names the asset they are in."""
    _, _, _, tokens, _, _, _, from_base, _ = _sn()
    native = tokens.native(chain.active().key)
    account = int(wallet, 16)
    r = _rpc(pid)
    try:
        block = r.latest_block()
        bal, (paused,), (key, expiry), limits, spent = r.views(
            (native.address, "balance_of", account), (account, "is_paused"), (account, "get_session"),
            (account, "get_token_limits", native.address), (account, "get_token_spent_today", native.address),
            block=_at(block))
    finally:
        r.close()
    now = int(block["timestamp"])
    active = key != 0 and expiry > now
    daily, spent_today = _u256(*limits[2:4]), _u256(*spent[:2])
    return {"balance_eth": from_base(_u256(*bal[:2])), "paused": bool(paused), "unit": native.symbol,
            "daily_eth": from_base(daily) if active else None, "spent_today_eth": from_base(spent_today),
            "remaining_today_eth": from_base(max(0, daily - spent_today)) if active else None}


# ---------------------------------------------------------------- events

class _Budget:
    def __init__(self):
        self.t0, self.requests = time.monotonic(), 0

    def left(self) -> bool:
        return time.monotonic() - self.t0 < TIME_BUDGET_S


def _events(r, budget: _Budget, address: int, keys: list, from_block: int,
            to_block: int | None = None) -> tuple[list[dict], str | None]:
    """(events, error): every event of `address` matching `keys` from `from_block` to `to_block` (default: the latest
    block), oldest first. `error` says why the list may be incomplete."""
    out, token = [], None
    for _ in range(MAX_EVENT_PAGES):
        if not budget.left():
            return out, "stopped after the time budget"
        f = {"from_block": {"block_number": from_block},
             "to_block": "latest" if to_block is None else {"block_number": to_block}, "address": _hex(address),
             "keys": [[hex(k) for k in group] for group in keys], "chunk_size": EVENT_CHUNK}
        if token:
            f["continuation_token"] = token
        budget.requests += 1
        page = r.call("starknet_getEvents", [f])
        if not isinstance(page, dict) or not isinstance(page.get("events"), list):
            raise EngineError("rpc", "The RPC sent a malformed event page.")
        out += [e for e in page["events"] if isinstance(e, dict)]
        token = page.get("continuation_token")
        if not token:
            return out, None
    return out, f"more than {MAX_EVENT_PAGES} pages of events"


def deploy_block(pid: str, r, budget: _Budget, account: int) -> int:
    """The block the account was deployed in: recorded, else found by a binary search of starknet_getClassHashAt
    (the account has a class from its deploy block on) and recorded for next time."""
    _, _, profiles, _, KNOWN_CHAINS, _, _, _, rpc_error = _sn()
    chain_id = KNOWN_CHAINS[chain.active().key]
    known = profiles.deploy_block(pid, _hex(account), chain_id)
    if known is not None:
        return known
    budget.requests += 1
    hi = int(r.call("starknet_blockNumber", []))
    lo = 0

    def exists(n: int) -> bool:
        budget.requests += 1
        try:
            r.call("starknet_getClassHashAt", [{"block_number": n}, _hex(account)])
            return True
        except rpc_error as e:
            if e.transport or e.unreached:
                raise
            return False
    if not exists(hi):
        raise EngineError("refused", f"There is no contract at {_hex(account)} on {chain.active().name}.")
    for _ in range(DEPLOY_SEARCH_STEPS):
        if lo >= hi:
            break
        mid = (lo + hi) // 2
        if exists(mid):
            hi = mid
        else:
            lo = mid + 1
    profiles.remember_deploy_block(pid, _hex(account), chain_id, hi)
    return hi


def _block_headers(r, budget: _Budget, blocks: set[int]) -> dict[int, dict]:
    """{block: {"time": unix seconds, "sequencer": int}} for the blocks that could be read."""
    blocks = sorted(b for b in blocks if isinstance(b, int))
    if not blocks:
        return {}
    budget.requests += 1
    res = r.batch([("starknet_getBlockWithTxHashes", [{"block_number": b}]) for b in blocks])
    out = {}
    for b, x in zip(blocks, res):
        try:
            out[b] = {"time": int(x["timestamp"]), "sequencer": int(x["sequencer_address"], 16)}
        except (KeyError, TypeError, ValueError):
            continue
    return out


# the unit a receipt's actual_fee is paid in, and the token that is
FEE_UNIT_TOKEN = {"FRI": "STRK", "WEI": "ETH"}


def _fees(r, budget: _Budget, txs: list[str]) -> dict[str, tuple[str, int]]:
    """{tx: (token symbol, fee in base units)} from the receipts of `txs` (those that could be read)."""
    if not txs:
        return {}
    budget.requests += 1
    out = {}
    for tx, rc in zip(txs, r.receipts(txs)):
        try:
            fee = rc["actual_fee"]
            out[tx] = (FEE_UNIT_TOKEN[fee["unit"]], int(fee["amount"], 16))
        except (KeyError, TypeError, ValueError):
            continue
    return out


# ---------------------------------------------------------------- the on-chain details view

def details(pid: str, info: dict) -> dict:
    """The account at one block: its class, balances, owner, guardian, session, limits, fee caps, timelock, queued owner
    calls and allowlist (rebuilt from its RecipientSet events up to that block, then each address checked with
    is_allowed_recipient at it). The keys the two chains share are the Ethereum details' (chain_details.read):
    "code", "balance_eth" (the native asset, named by "unit"), "session" with its "*_eth" amounts; there is no
    private vault and there are no subscriptions, so those keys are absent."""
    sel, owner, profiles, tokens, KNOWN_CHAINS, _, chain_id_int, from_base, rpc_error = _sn()
    wallet = info.get("wallet")
    if not wallet:
        raise EngineError("refused", "This wallet has no account yet. Deploy one or enter its address first.")
    account = int(wallet, 16)
    listed = tokens.TOKENS[chain.active().key]
    native = tokens.native(chain.active().key)
    budget = _Budget()
    r = _rpc(pid)
    try:
        budget.requests += 2
        if r.chain_id() != chain_id_int(KNOWN_CHAINS[chain.active().key]):
            raise EngineError("refused", f"The RPC is not on {chain.active().name}.")
        block = r.latest_block()
        at = _at(block)
        budget.requests += 3
        state = owner.read_state(r, account, {s: k.address for s, k in listed.items()}, block=at)
        balances = r.views(*[(k.address, "balance_of", account) for k in listed.values()], block=at)
        cls = owner.class_hash_at(r, account, block=at)
        queued = []
        for qid in range(max(0, state["queued_count"] - MAX_QUEUED_SHOWN), state["queued_count"]):
            q = owner.read_queued(r, account, qid, block=at)
            budget.requests += 1
            queued.append({"id": qid, "eta": q["eta"], "eta_at": _utc(q["eta"]), "slow": q["slow"],
                           "executed": q["executed"], "cancelled": q["cancelled"],
                           "title": profiles.queued(pid).get(qid, {}).get("title")})
        allow = _allowlist(pid, r, budget, account, sel, at["block_number"])
    except rpc_error as e:
        raise EngineError("rpc", f"RPC: {e}") from None
    finally:
        r.close()
    now = int(block["timestamp"])
    try:
        build = owner.account_class()[0]
    except owner.OwnerCallError:
        build = None
    amounts = {s: _u256(*b[:2]) for s, b in zip(listed, balances)}
    mine = state["tokens"][native.symbol]
    key, expiry = state["session_key"], state["session_expiry"]
    session = None if key == 0 else {
        "key": _hex(key), "is_ours": _hex(key) == str(info.get("session_address") or "").lower(),
        "expires": expiry, "expires_at": _utc(expiry), "expired": expiry <= now,
        "per_tx_eth": from_base(mine["per_tx"], native.decimals), "daily_eth": from_base(mine["daily"], native.decimals),
        "spent_today_eth": from_base(mine["spent_today"], native.decimals),
        "remaining_today_eth": from_base(max(0, mine["daily"] - mine["spent_today"]), native.decimals),
    }
    return {
        "chain": chain.active().key, "wallet": wallet, "chain_id": KNOWN_CHAINS[chain.active().key],
        "block": at["block_number"], "block_time": _utc(now), "unit": native.symbol,
        "code": {"hash": _hex(cls) if cls is not None else None, "kind": "class",
                 "matches_build": None if build is None or cls is None else cls == build},
        "balance_eth": from_base(amounts[native.symbol], native.decimals),
        "balances": [{"symbol": s, "amount": from_base(amounts[s], k.decimals)} for s, k in listed.items()],
        "owner": _hex(state["owner"]), "owner_expected": info.get("owner"),
        "guardian": _hex(state["guardian"]) if state["guardian"] else None,
        "paused": state["paused"], "session": session,
        "tokens": [{"symbol": s, "per_tx": from_base(v["per_tx"], listed[s].decimals),
                    "daily": from_base(v["daily"], listed[s].decimals),
                    "spent_today": from_base(v["spent_today"], listed[s].decimals)}
                   for s, v in state["tokens"].items() if s != native.symbol],
        "fees": {"per_tx": from_base(state["fee_per_tx"]), "daily": from_base(state["fee_daily"]),
                 "spent_today": from_base(state["fee_spent_today"]), "unit": native.symbol},
        "delay": state["delay"], "queued": queued, "queued_count": state["queued_count"],
        "allowlist": allow, "requests": budget.requests,
    }


def _allowlist(pid: str, r, budget: _Budget, account: int, sel, block: int) -> dict:
    """Who the account may pay at `block`: the addresses its RecipientSet events last set to allowed, each checked with
    is_allowed_recipient at that block."""
    start = deploy_block(pid, r, budget, account)
    events, error = _events(r, budget, account, [[sel("RecipientSet")]], start, block)
    allowed: dict[int, bool] = {}
    for e in events:
        try:
            allowed[int(e["keys"][1], 16)] = bool(int(e["data"][0], 16))
        except (KeyError, IndexError, TypeError, ValueError):
            continue
    candidates = [a for a, ok in allowed.items() if ok]
    checked = r.views(*[(account, "is_allowed_recipient", a) for a in candidates],
                      block={"block_number": block}) if candidates else []
    budget.requests += 1 if candidates else 0
    return {"addresses": [_hex(a) for a, (ok,) in zip(candidates, checked) if ok], "complete": error is None,
            "error": error, "from_block": start, "requests": budget.requests}


# ---------------------------------------------------------------- the on-chain payment history

def history(pid: str, wallet: str, local_rows: list[dict], names: dict[str, str]) -> dict:
    """Payments out of the account: every Transfer event of a listed token whose sender is the account (the session
    key's payments and the owner's), merged with the signer's own log by transaction hash. A local payment with no
    event gets its receipt read, to tell pending from failed. Same row form as payments_chain.chain, plus "fee".

    The fee an account pays for its own transaction is a Transfer too: one of the fee token, from the account to the
    block's sequencer, for the receipt's actual_fee. That one is not a payment: it is taken out of the rows and shown as
    the "fee" of the transaction's payment rows."""
    sel, _, _, tokens, _, _, _, from_base, rpc_error = _sn()
    account = int(wallet, 16)
    listed = tokens.TOKENS[chain.active().key]
    budget = _Budget()
    r = _rpc(pid)
    errors, found = [], []
    try:
        start = deploy_block(pid, r, budget, account)
        budget.requests += 1
        tip = int(r.call("starknet_blockNumber", []))
        for symbol, k in listed.items():
            events, error = _events(r, budget, k.address, [[sel("Transfer")], [account]], start, tip)
            if error:
                errors.append(f"{symbol}: {error}")
            for e in events:
                try:
                    to, amount = int(e["keys"][2], 16), _u256(int(e["data"][0], 16), int(e["data"][1], 16))
                except (KeyError, IndexError, TypeError, ValueError):
                    continue
                found.append({"tx": _hex(int(e["transaction_hash"], 16)), "to": _hex(to), "symbol": symbol,
                              "decimals": k.decimals, "amount_units": amount, "block": e.get("block_number")})
        headers = _block_headers(r, budget, {f["block"] for f in found})
        fees = _fees(r, budget, sorted({f["tx"] for f in found}))
        paid_fee = {}                           # tx -> "amount SYMBOL", once its fee transfer is found
        payments = []
        for f in found:
            fee = fees.get(f["tx"])
            sequencer = headers.get(f["block"], {}).get("sequencer")
            if (f["tx"] not in paid_fee and fee == (f["symbol"], f["amount_units"]) and sequencer is not None
                    and int(f["to"], 16) == sequencer):
                paid_fee[f["tx"]] = f"{from_base(f['amount_units'], f['decimals'])} {f['symbol']}"
            else:
                payments.append(f)
        times = {b: h["time"] for b, h in headers.items()}
        local_by_tx = {_norm(l["tx"]): l for l in local_rows}
        rows, seen = [], set()
        native = tokens.native(chain.active().key)
        for f in sorted(payments, key=lambda x: x["block"] if isinstance(x["block"], int) else tip + 1, reverse=True):
            seen.add(f["tx"])
            amount = from_base(f["amount_units"], f["decimals"])
            rows.append({"tx": f["tx"], "to": f["to"], "name": names.get(f["to"].lower()),
                         "amount_eth": amount if f["symbol"] == native.symbol else None,
                         "amount": f"{amount} {f['symbol']}", "time": _utc(times.get(f["block"])), "block": f["block"],
                         "kind": "payment" if f["symbol"] == native.symbol else "token",
                         "by": "session" if f["tx"] in local_by_tx else "account", "status": "confirmed",
                         "source": "both" if f["tx"] in local_by_tx else "chain", "fee": paid_fee.get(f["tx"])})
        missing = [l for tx, l in local_by_tx.items() if tx not in seen]
        receipts = r.receipts([l["tx"] for l in missing]) if missing else []
        budget.requests += 1 if missing else 0
        for l, rc in zip(missing, receipts):
            block = rc.get("block_number") if isinstance(rc, dict) else None
            if isinstance(rc, rpc_error):
                status = "unknown"
            elif rc is None:
                status = "pending"
            elif rc.get("execution_status") == "REVERTED":
                status = "failed"           # a reverted transaction still paid its fee
            else:
                status = "no payment event"
            rows.append({**l, "status": status, "source": "local", "block": block})
    except rpc_error as e:
        raise EngineError("rpc", f"The RPC failed while reading payments: {e}") from None
    finally:
        r.close()
    rows.sort(key=lambda x: x["block"] if isinstance(x.get("block"), int) else tip + 1, reverse=True)
    error = "; ".join(errors) or None
    return {"rows": rows[:MAX_ROWS], "block": tip, "from_block": start, "complete": error is None, "error": error,
            "requests": budget.requests, "seconds": round(time.monotonic() - budget.t0, 2)}


def _norm(tx: str) -> str:
    try:
        return _hex(int(tx, 16))
    except (TypeError, ValueError):
        return str(tx).lower()
