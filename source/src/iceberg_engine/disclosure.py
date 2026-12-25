"""What of the user's data leaves this computer, and to whom: shown on the approval card (before signing), under the
transaction hash (after), and as one line where wallet reads happen (Wallet tab, account home).

Each item is {"who": recipient, "what": what it gets}. Only facts this engine knows are stated:
  - what a transaction makes public on-chain, from the exact call on the approval card;
  - who receives the requests: the Starknet RPC the admin chose (its host), which sees this computer's IP address,
    any API key in its URL, and every request made to build, check and send the transaction.
A contact name typed by the user is never in these lines: it stays on this computer."""

# TUNABLE PARAMETERS
SHOWN_REQUESTS = 40           # distinct requests listed per payment; the rest are counted in one line

from urllib.parse import urlsplit

PUBLIC = "Public chain (anyone, permanently)"

# Why a payment makes each request, shown under it, by JSON-RPC method.
WHY_METHOD = {
    "starknet_chainId": "to confirm the network is the wallet's before signing",
    "starknet_blockNumber": "the latest block number, to know how current the other answers are",
    "starknet_getBlockWithTxHashes": "the latest block (its time and gas prices), to date the checks and set the fee",
    "starknet_call": "a read of the account or a token (limits, allowlist, balance, pause), to check the payment",
    "starknet_getNonce": "the account's next nonce, which the transaction must carry",
    "starknet_estimateFee": "a dry run of the transaction, to see it would succeed and what it costs",
    "starknet_getClassHashAt": "which contract class the account runs, to confirm it is an IcebergAccount",
    "starknet_addInvokeTransaction": "the payment itself, to be broadcast",
    "starknet_getTransactionReceipt": "whether the transaction was accepted and succeeded",
    "starknet_getStorageProof": "account settings with a proof, to check them against the settled block",
}


def why(item: dict) -> str:
    """Why a payment made this request, in a few words ("" if this engine does not know the method)."""
    return WHY_METHOD.get(item.get("method"), "")


def route(force: bool = False) -> dict:
    """{"host": the configured RPC's host, or None when none is chosen}. Never raises. `force` is accepted for the
    callers that ask for a fresh answer: nothing is cached."""
    try:
        from . import admin_starknet
        url = admin_starknet._rpc_url()
    except Exception:   # noqa: BLE001 - no wallet support: nothing is sent anyway
        url = ""
    return {"host": (urlsplit(url).hostname or "?") if url else None}   # host only: a path can hold an API key


def reads(r: dict | None = None) -> list[dict]:
    """Who sees wallet reads (balance, limits, payment checks)."""
    r = r or route()
    if r["host"] is None:
        return [{"who": "Nobody", "what": "no RPC is chosen, so no wallet read leaves this computer"}]
    return [{"who": r["host"], "what": "every wallet read: your account and session-key addresses, balances and "
                                       "limits, with this computer's IP and any API key in the RPC URL"}]


def _send(r: dict) -> list[dict]:
    """Who gets the signed transaction, and the reads made to build and check it."""
    return [{"who": r["host"] or "?", "what": "the signed transaction and the wallet reads before and after it, with "
                                              "this computer's IP and any API key in the RPC URL. It forwards the "
                                              "transaction to the Starknet sequencer"}]


def _amount(units, decimals) -> str:
    from policy_wallet.assets import show
    try:
        return show(int(units), int(decimals))
    except (TypeError, ValueError):
        return str(units)


def _public(payload: dict) -> str | None:
    """What the transaction makes public, from its exact call. None for an unknown call."""
    c = payload.get("call") if isinstance(payload.get("call"), dict) else {}
    fn = c.get("function")
    wallet = payload.get("wallet", "?")
    # The account pays the fee and sends the transaction; the session key only signs it. Its public key is not in
    # the transaction, but the account's settings, which anyone can read, name it.
    head = f"your account {wallet} (the sender, which pays the fee), the time"
    if fn == "transfer":
        return f"{head}, the recipient {c.get('to')} and {_amount(c.get('amount'), c.get('decimals', 18))} {c.get('symbol')}"
    if fn == "pause":
        return f"{head}, and that the account is frozen"
    return None


def requests(items: list | None, r: dict | None = None) -> list[dict]:
    """The requests one payment actually made (policy_wallet.rpc.record_requests), as {"who", "what", "why"} lines
    ("why" only when this engine knows the method, see WHY_METHOD): each request on its own line (repeats folded
    into one, "x3"), listed under the RPC host that received it."""
    if not items:
        return []
    r = r or route()
    seen: dict[tuple[str, str, str], int] = {}
    for it in items:
        method, about = it.get("method", "?"), it.get("about") or ""
        key = (r.get("host") or "?", f"{method} {about}".strip(), why(it))
        seen[key] = seen.get(key, 0) + 1
    out = [{"who": who, "what": what + (f" (x{n})" if n > 1 else ""), **({"why": need} if need else {})}
           for (who, what, need), n in list(seen.items())[:SHOWN_REQUESTS]]
    if len(seen) > SHOWN_REQUESTS:
        out.append({"who": "...", "what": f"{len(seen) - SHOWN_REQUESTS} more requests not listed"})
    return out


def payment(preview: dict, r: dict | None = None) -> list[dict]:
    """The approval card's list: what this action sends out, and to whom."""
    payload = preview.get("payload") if isinstance(preview.get("payload"), dict) else {}
    out = []
    if (what := _public(payload)) is not None:
        out.append({"who": PUBLIC, "what": what})
    return out + _send(r or route())
