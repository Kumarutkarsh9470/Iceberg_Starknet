"""The chain-independent core of the session signer (SignerCore) and what the chain's signer shares with it.

starknet_wallet.signer.StarknetSessionSigner builds on it. Two phases, so the human approves in the UI and the agent
graph can pause between them:

  prepare_*()        called while the agent graph runs (from the wallet account). Checks the PAUSED switch, the
                     signer's own policy and the account's on-chain rules, builds the exact transaction and keeps it
                     as a PENDING entry. Returns a PreparedAction (no key involved).
  approve_and_send() called by the approval panel with the password the human typed. Checks the pending entry is
                     the one the human saw (digest), unexpired and unused; decrypts the key, signs, sends, drops the
                     key, then waits (bounded, config.RECEIPT_WAIT_S) for the receipt.
  reconcile()        asks the chain about broadcasts whose outcome is still open and settles them.

The decrypted key exists only inside approve_and_send(). The password is a parameter of that call and is never
stored, logged, cached or put into agent/graph state. A signer object holds only the ENCRYPTED keystore.

Freeze: freeze_offchain() writes the PAUSED switch at once (no password); prepare_pause() builds the on-chain
pause() for the normal approval flow.
"""

# TUNABLE PARAMETERS
PASSWORD_ATTEMPTS = 3          # wrong passwords for one pending payment before it is cancelled
LOCKOUT_AFTER_FAILS = 5        # wrong passwords in a row (any payment) before approvals are locked
LOCKOUT_S = 15 * 60            # how long that lock lasts
PENDING_TTL_S = 300            # a prepared payment must be approved within this time (same as the approval step)
MAX_PENDING = 3                # at most this many payments waiting for approval; more is refused (flooding)
KEEP_FINISHED = 50             # outcomes kept in memory for the agent graph to read back
POLICY_VERSION_HEX = 16        # characters of the policy version (sha256 hex) shown in every prepared payload
MAX_NAME_CHARS = 64            # longest address-book name shown on the approval screen (display only)
NONCE_MEMORY_S = 600           # a nonce this signer broadcast is reserved locally this long (RPC "pending" can lag)

import hashlib
import json
import os
import re
import sys
import threading

import at_rest
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from approval.models import PreparedAction

from .config import Paths, RECEIPT_FOLLOW_S, UNKNOWN_RELEASE_S
from .signer_policy import base_to_text

SPENDS = ("send",)                  # kinds whose native value counts against the signer's daily limit
COUNTED = ("sent", "pending", "unknown", "partial")   # outcomes that count against the spending limits: on-chain, or
                                                      # maybe on-chain. "failed" and "dropped" moved nothing.
_NOT_MINED_YET = ("Broadcast, but not confirmed yet: the network accepted the transaction and has not mined it. "
                  "Do not pay again; the Wallet tab's payment list shows when it is confirmed or has failed.")


class SignerError(Exception):
    """The signer cannot start (missing keystore / wallet, wrong chain)."""


class WalletRefused(ValueError):
    """A payment was refused before anything was signed. ValueError so the executor reports it as a tool error.
    str() is written for the wallet owner (outcome first); `detail` keeps technical context for the audit log."""

    def __init__(self, message: str, detail: str | None = None):
        super().__init__(message)
        self.detail = detail


_FROZEN_LOCAL = "Nothing was sent: this wallet is frozen. Unfreeze it in Admin to make payments again."
_FROZEN_ONCHAIN = "Nothing was sent: this wallet is frozen on-chain. Only the owner can unfreeze it."


def _chain_error(e) -> "WalletRefused":
    """A chain or RPC failure while preparing: the owner gets the outcome, the audit log the RPC detail."""
    return WalletRefused("Nothing was sent: the network rejected this or could not be reached. Try again in a "
                               "moment.", detail=f"chain error: {e.revert or e}")


@dataclass
class Result:
    status: str                     # sent | pending | failed | unknown | dropped | partial | bad_password | declined |
                                    # rejected | locked | retry
                                    # sent: mined and successful (receipt status 1; extra.block)
                                    # pending: the RPC accepted it, no receipt yet; reconcile() settles it later
                                    # failed: mined and reverted (receipt status 0): nothing was paid
                                    # dropped: a pending / unknown broadcast the chain never got; its nonce is free
                                    # partial: a batch stopped after some transactions were sent (extra.tx_hashes)
                                    # retry: the RPC could not be reached and nothing was sent; the payment stays
                                    # open, so the user can approve again before it expires
                                    # unknown: signed and maybe broadcast (reply lost/odd); tx_hash = local hash
    reason: str | None = None
    tx_hash: str | None = None
    extra: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        out = {"status": self.status, **self.extra}
        if self.reason is not None:
            out["reason"] = self.reason
        if self.tx_hash is not None:
            out["tx_hash"] = self.tx_hash
        return out


@dataclass(frozen=True)
class FeeCondition:
    to: str
    value_wei: int
    limit_wei: int
    quoted_wei: int
    operator: str
    expected: bool

    def changed(self, fee_wei: int) -> bool:
        from operator import eq, ge, gt, le, lt, ne

        compare = {"eq": eq, "ne": ne, "ge": ge, "gt": gt, "le": le, "lt": lt}[self.operator]
        return compare(fee_wei, self.limit_wei) != self.expected

    def readback(self, fee_wei: int, unit: str = "STRK") -> str:
        """`unit`: the native asset's symbol."""
        symbol = {"gt": ">", "ge": "≥", "lt": "<", "le": "≤", "eq": "=", "ne": "≠"}[self.operator]
        result = self.expected != self.changed(fee_wei)
        return (f"Primary transfer fee {base_to_text(fee_wei)} {unit} {symbol} {base_to_text(self.limit_wei)} {unit} is "
                f"{str(result).lower()}.")


@dataclass
class _Pending:
    kind: str                       # send | pause | token
    tx: dict
    tx_hash: str                    # unsigned tx hash
    expect: tuple                   # (function name, args) the signed calldata must decode to
    prepared: PreparedAction
    digest: str
    expires_at: float
    value_wei: int = 0
    to: str | None = None
    attempts: int = 0
    result: Result | None = None
    target: str | None = None       # the contract the tx calls when it is not the account (a token)
    fee_condition: FeeCondition | None = None
    more: list = field(default_factory=list)   # a batch: further (tx, unsigned hash, expect), sent after `tx`
    sent_at: float = 0.0            # when it was handed to the RPC (0: never)
    charged_wei: int = 0            # what the daily spend record holds for this payment ...
    charged_day: str = ""           # ... and the UTC day it was added to
    watchers: list = field(default_factory=list)   # fn(outcome dict), called when the chain changes the outcome
    policy_version: str = ""        # the signer's policy_version() when prepared: signed only under the same one


def _nonces(entry) -> list[int]:
    """Every nonce an entry's transactions use: its own, then a batch's further ones."""
    more = getattr(entry, "more", None) or []
    return [n for n in (entry.tx.get("nonce"), *(t.get("nonce") for t, _, _ in more)) if isinstance(n, int)]


def _sent_nonces(entry: "_Pending") -> list[int]:
    """Nonces of this entry the RPC accepted (mined, failed on-chain or still on their way): all of them, or the
    accepted prefix of a batch that stopped part way. An "unknown" or "dropped" broadcast reserves none."""
    if entry.result is None or entry.result.status not in ("sent", "pending", "failed", "partial"):
        return []
    extra = getattr(entry.result, "extra", None) or {}
    if "broadcast" in extra:        # a batch settled from its receipts: tx_hashes then lists only the notes paid
        return _nonces(entry)[:extra["broadcast"]]
    if entry.result.status == "partial":
        return _nonces(entry)[:len(extra.get("tx_hashes", []))]
    return _nonces(entry)


def _hashes(entry: "_Pending") -> list[str]:
    """Hashes of the transactions of this entry that were handed to the RPC (a batch: the accepted notes)."""
    r = entry.result
    return list(r.extra.get("tx_hashes") or ([r.tx_hash] if r.tx_hash else []))


def _open(entry: "_Pending", now: float) -> bool:
    """Handed to the RPC, and the chain's verdict is still missing: reconcile() asks about it. A "dropped" one is
    asked about too, in case it shows up late."""
    r = entry.result
    if r is None or not entry.sent_at or now - entry.sent_at > RECEIPT_FOLLOW_S or not r.tx_hash:
        return False
    return r.status in ("pending", "unknown", "dropped") or (r.status in ("sent", "partial") and not r.extra.get("mined"))


def _next_nonce(rpc_nonce: int, pending: dict, now: float) -> int:
    """The RPC's pending nonce, raised past any nonce this signer broadcast recently. A load-balanced or slow
    RPC can still report a just-sent nonce as free; reusing it would collide with the payment already sent.
    Only nonces the RPC accepted count (_sent_nonces): skipping past a nonce that never reached the chain would
    leave a gap and the new transaction stuck."""
    used = [n for e in pending.values() if e.expires_at > now - NONCE_MEMORY_S for n in _sent_nonces(e)]
    return max([rpc_nonce, *(n + 1 for n in used)])


_AUDIT_LOCK = threading.Lock()
GENESIS_HASH = "0" * 64


def _entry_hash(line: dict) -> str:
    body = {k: v for k, v in line.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, default=str, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _last_hash(path) -> str:
    """entry_hash of the last audit line (a legacy line without one: the SHA-256 of its text); GENESIS_HASH for a new log."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 65536))
            tail = fh.read().splitlines()
    except OSError:
        return GENESIS_HASH
    last = next((l for l in reversed(tail) if l.strip()), None)
    if last is None:
        return GENESIS_HASH
    try:
        h = json.loads(at_rest.unseal(last.decode("utf-8"))).get("entry_hash")
        if isinstance(h, str) and len(h) == 64:
            return h
    except (ValueError, AttributeError, UnicodeError, OSError):
        pass
    return hashlib.sha256(last).hexdigest()


class SignerCore:
    """Chain-independent bookkeeping of a session signer: the hash-chained audit log, the daily spend record,
    the approval window, cancel / finish / settle hooks, the off-chain freeze, nonce reservations and the
    policy-version and Cedar re-checks at the signing boundary. starknet_wallet.signer.StarknetSessionSigner adds
    the chain's reads, transactions and signing, and defines status(), outcome(), policy_version(),
    _reload_config() and reconcile().

    A subclass sets self.policy, self.wallet, self.address and self.keystore, then calls init_core()."""

    def init_core(self) -> None:
        """The state every signer keeps: called at the end of a subclass's __init__."""
        self.lock = threading.RLock()       # the engine runs each request on its own thread
        self._pending: dict[str, _Pending] = {}
        self._fails = 0
        self._locked_until = 0.0

    def audit(self, event: str, **data) -> None:
        line = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **data}
        with _AUDIT_LOCK:
            line["prev_hash"] = _last_hash(Paths.audit)     # hash chain: an edited or deleted earlier line breaks it
            line["entry_hash"] = _entry_hash(line)          # (history.verify_audit_chain); legacy lines are chained by text
            with open(Paths.audit, "a", encoding="utf-8") as fh:
                fh.write(at_rest.seal_line(json.dumps(line, default=str)) + "\n")

    @staticmethod
    def _today() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def spent_today(self) -> int:
        """The native asset (base units) this signer sent today. No file yet: 0. A file that cannot be read, or is not exactly
        {"date": "YYYY-MM-DD", "spentWei": "<non-negative integer>"}, refuses instead of counting as zero
        (which would reset the daily limit)."""
        try:
            text = at_rest.read_text(Paths.spend)   # Locked (OSError): refuses below
        except FileNotFoundError:
            return 0
        except OSError as e:
            raise WalletRefused("Nothing was sent: this wallet's daily spending record can't be read, so I "
                                      "won't sign anything until it is fixed.",
                                      detail=f"{Paths.spend}: {type(e).__name__}") from None
        try:
            s = json.loads(text)
            date, wei = s["date"], s["spentWei"]
            if not isinstance(date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
                raise ValueError("date")
            if isinstance(wei, str) and wei.isascii() and wei.isdigit():
                wei = int(wei)
            if type(wei) is not int or wei < 0:
                raise ValueError("spentWei")
        except (ValueError, KeyError, TypeError):
            raise WalletRefused("Nothing was sent: this wallet's daily spending record is damaged, so I "
                                      "won't sign anything until it is fixed.", detail=str(Paths.spend)) from None
        return wei if date == self._today() else 0

    def _add_spend(self, wei: int) -> None:
        """Atomic: a crash leaves the old record or the new one, never a half-written file. `wei` is negative
        when a counted payment turned out to have failed or never arrived (_sync_spend)."""
        tmp = Paths.spend.with_name(Paths.spend.name + ".tmp")
        tmp.write_text(at_rest.seal_for(Paths.spend, json.dumps({"date": self._today(),
                                                                "spentWei": str(max(0, self.spent_today() + wei))})),
                       encoding="utf-8")
        os.replace(tmp, Paths.spend)
        at_rest.commit(Paths.spend)

    def _sync_spend(self, pid: str, entry: "_Pending") -> None:
        """Make the daily spend record match this payment's outcome: counted while it is or may be on-chain
        (COUNTED), taken back once the chain shows it failed or never arrived. A charge made on an earlier UTC
        day left with that day's record: nothing to take back today, and nothing to add a second time."""
        want = entry.value_wei if entry.kind in SPENDS and entry.result.status in COUNTED else 0
        today = self._today()
        have = entry.charged_wei
        if want == have or (have and entry.charged_day != today):
            return
        try:
            self._add_spend(want - have)
            entry.charged_wei, entry.charged_day = want, today
        except (OSError, WalletRefused) as e:
            entry.result.extra["bookkeeping_error"] = f"daily spend not recorded ({type(e).__name__})"
            print(f"[policy_wallet] spend record failed for {pid}: {type(e).__name__}", file=sys.stderr)

    def _drop_expired(self, now: float) -> None:
        for pid in [p for p, e in self._pending.items() if e.result is None and now >= e.expires_at]:
            self._finish(pid, Result("rejected", "Nothing was sent: the approval window closed. Send the request again."))
        done = [p for p, e in self._pending.items() if e.result is not None]
        for pid in done[:-KEEP_FINISHED]:
            del self._pending[pid]

    def _finish(self, pid: str, result: Result) -> Result:
        entry = self._pending[pid]
        entry.result = result        # first: a failed audit write must not leave the payment open (re-signable)
        try:
            self.audit(result.status, pendingId=pid, kind=entry.kind, txHash=entry.tx_hash,
                       **({"sentTx": result.tx_hash} if result.tx_hash else {}),
                       **({"reason": result.reason} if result.reason else {}))
        except OSError as e:
            result.extra["bookkeeping_error"] = f"audit log not written ({type(e).__name__})"
            print(f"[policy_wallet] audit write failed for {pid}: {type(e).__name__}", file=sys.stderr)
        return result

    def cancel(self, pending_id: str, reason: str = "declined by the user") -> None:
        with self.lock:
            entry = self._pending.get(pending_id)
            if entry is not None and entry.result is None:
                self._finish(pending_id, Result("declined", reason))

    def on_settle(self, pending_id: str, fn) -> None:
        """`fn(outcome dict)` is called each time the chain changes this payment's outcome after it was first
        reported (pending -> sent / failed, unknown -> sent / failed / dropped ...). policy_wallet.flow uses it to
        keep the Cedar ledgers in line."""
        with self.lock:
            entry = self._pending.get(pending_id)
            if entry is not None:
                entry.watchers.append(fn)

    def unsettled(self) -> bool:
        """True while reconcile() has something to ask the chain about (so callers can skip the RPC request)."""
        with self.lock:
            return bool(self._to_ask(time.time()))

    def _to_ask(self, now: float) -> list[tuple]:
        """(pendingId, entry) of every open broadcast. A "dropped" one is left alone once a later payment was
        accepted with its nonce: the two can never both be mined, and when the later one is byte-identical (same
        nonce, call and fees give the same hash) its receipt belongs to that later payment, not to this one."""
        reused = {n for e in self._pending.values() for n in _sent_nonces(e)}
        return [(pid, e) for pid, e in self._pending.items()
                if _open(e, now) and not (e.result.status == "dropped" and e.tx["nonce"] in reused)]

    def _set(self, pid: str, entry: "_Pending", new: Result) -> None:
        """The chain changed a broadcast payment's outcome: keep it, log it (history.py lists a payment by its
        "sent" line), bring the daily spend in line and tell the watchers (the Cedar ledgers)."""
        old, entry.result = entry.result, new
        all_paid = (new.status in ("sent", "partial") and new.extra.get("mined")
                    and len(_hashes(entry)) == new.extra.get("broadcast", len(_hashes(entry))))
        try:
            if new.status == "sent" and old.status in ("unknown", "dropped"):
                self.audit("sent", pendingId=pid, kind=entry.kind, txHash=entry.tx_hash, sentTx=new.tx_hash)
            self.audit("confirmed" if all_paid else new.status, pendingId=pid, kind=entry.kind, txHash=entry.tx_hash,
                       sentTx=new.tx_hash, was=old.status,
                       **({"block": new.extra["block"]} if "block" in new.extra else {}),
                       **({"reason": new.reason} if new.reason else {}))
        except OSError as e:
            new.extra["bookkeeping_error"] = f"audit log not written ({type(e).__name__})"
            print(f"[policy_wallet] audit write failed for {pid}: {type(e).__name__}", file=sys.stderr)
        self._sync_spend(pid, entry)
        for fn in list(entry.watchers):
            try:
                fn(self.outcome(pid))
            except Exception as e:  # noqa: BLE001 - a ledger hook must not undo the settled outcome
                new.extra["bookkeeping_error"] = f"spending ledger not updated ({type(e).__name__})"
                print(f"[policy_wallet] settle hook failed for {pid}: {type(e).__name__}", file=sys.stderr)

    def freeze_offchain(self, source: str) -> None:
        """Instant, no password: from now on nothing is signed except the on-chain pause()."""
        if not Paths.paused.exists():
            Paths.paused.write_text(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "by": source}) + "\n",
                                    encoding="utf-8")
        with self.lock:
            for pid, e in self._pending.items():
                if e.result is None and e.kind != "pause":
                    self._finish(pid, Result("rejected", "Nothing was sent: the wallet was frozen."))
        self.audit("freeze_offchain", by=source)

    def _policy_changed(self, entry: "_Pending") -> str | None:
        """Why `entry` must not be signed because the policy changed since it was prepared, else None. A pause is
        never held back (freezing must always work)."""
        try:
            now = self.policy_version()
        except Exception as e:  # noqa: BLE001 - fail closed
            return f"Nothing was signed: the wallet's rules could not be read ({type(e).__name__})."
        if now != entry.policy_version:
            self.audit("policy_changed", pendingId=next((p for p, e in self._pending.items() if e is entry), None),
                       prepared=entry.policy_version, now=now)
            return ("Nothing was signed: your limits, spending rules or contacts changed after this was prepared. "
                    "Send the request again to review it under the new settings.")
        return None

    def _final_authorization(self, entry: "_Pending") -> str | None:
        """The owner's off-chain (Cedar) rules, checked again at the signing boundary for every kind. Set by
        policy_wallet.flow as `authorize_send(kind, to, value_wei, chain_id, prepared) -> reason | None`:
        the clock and the 24h totals can change while the preview is open. Any failure refuses."""
        check = getattr(self, "authorize_send", None)
        if check is None:
            return None
        try:
            return check(entry.kind, entry.to, entry.value_wei, self._rules_chain_id(entry), entry.prepared)
        except Exception as e:  # noqa: BLE001 - fail closed
            return f"the spending rules could not be checked ({type(e).__name__}); nothing was signed"

    def _rules_chain_id(self, entry: "_Pending") -> int:
        """The id the owner's Cedar rules know this transaction's network by: here the transaction's own chain id."""
        return entry.tx["chainId"]

    def _nonce_taken(self, pending_id: str, entry: "_Pending") -> str | None:
        """Two payments prepared side by side get the same pending nonce. Once one is signed, the other would
        replace it or fail: refuse it, the user prepares it again with a fresh nonce. The caller runs reconcile()
        first, so a broadcast the chain never got ("dropped") no longer holds its nonce."""
        mine = set(_nonces(entry))
        now = time.time()
        for pid, other in self._pending.items():
            if pid == pending_id or other.result is None:
                continue
            if other.result.status == "unknown":
                if (why := self._held_by(other, mine, now)):
                    return why.replace("Nothing was sent: ", "", 1) + " Nothing was signed."
            elif (taken := mine & set(_sent_nonces(other))):
                return (f"another payment already used nonce {min(taken)}; nothing was signed. "
                        "Run the request again")
        return None

    def _held_by(self, other: "_Pending", nonces: set, now: float) -> str | None:
        """Why `nonces` cannot be used while the "unknown" broadcast `other` may still land (only its first
        transaction may have gone out: a batch stops there), or None. Signing a second transaction with that nonce
        now could replace the first, or lose to it after the password was typed."""
        if not set(_nonces(other)[:1]) & nonces:
            return None
        left = int(UNKNOWN_RELEASE_S - (now - other.sent_at)) + 1
        when = (f"If the network still does not show it in about {left} s, it is cancelled and you can pay again; "
                "ask again then." if left > 1 else
                "The network could not confirm yet whether it arrived; ask again in a moment.")
        return (f"Nothing was sent: an earlier payment may still be on its way (transaction {other.result.tx_hash}), "
                f"and a new one now could collide with it or pay twice. {when}")

    def _nonce_held(self, nonce: int, now: float) -> str | None:
        """Prepare time: the nonce the next transaction would get is still held by an "unknown" broadcast."""
        for other in self._pending.values():
            if other.result is not None and other.result.status == "unknown" and (why := self._held_by(other, {nonce}, now)):
                return why
        return None

