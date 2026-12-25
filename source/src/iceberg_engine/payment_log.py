# TUNABLE PARAMETERS
MAX_ROWS = 200                  # payments shown, newest first

"""The logged-in session's payments from the signer's own log (audit.jsonl): what its session key broadcast, native
and token payments (policy_wallet.history.activity). No RPC. starknet_views.history merges these rows with the
account's transfers read from the chain."""

from core import chain

_LOCAL_KINDS = {"send": "payment", "token": "token"}


def local(audit_path, names: dict[str, str]) -> list[dict]:
    """Rows from the signer's log, newest first. `names`: lowercase address -> contact name."""
    from policy_wallet.history import activity
    rows = []
    for h in reversed(activity(audit_path, chain.active().native_symbol)):
        to = h["to"]
        rows.append({"tx": h["tx"], "to": to, "name": names.get(to.lower()) if to else None,
                     "amount_eth": h["amount_eth"], "amount": h["amount"],
                     "time": local_time(h.get("confirmed_at")), "kind": _LOCAL_KINDS.get(h["kind"], h["kind"]),
                     "by": "session", "status": "sent", "source": "local"})
    return rows[:MAX_ROWS]


def local_time(ts) -> str | None:
    if not isinstance(ts, str):
        return None
    try:
        from datetime import datetime, timezone
        return datetime.fromisoformat(ts).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return None
