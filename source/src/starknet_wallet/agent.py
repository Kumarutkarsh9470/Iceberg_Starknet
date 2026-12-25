"""AGENT side of the wallet: the IcebergAccount as the executor's wallet (single process).

StarknetWalletAccount is the wallet the executor uses after a session login. Its own address is the IcebergAccount
contract, which holds the funds and is the transactions' sender. A payment does NOT sign: it asks the in-process
StarknetSessionSigner to PREPARE the exact transaction and returns the PreparedAction. The graph then pauses for the
human (policy_wallet.flow), and the approval panel calls the signer's approve_and_send() with the password.

Payments in the native asset (send_transaction), token payments (prepare_send_token), balances, fee estimates, the
wallet's limits and the freeze are offered. There are no swap, wrap, lending, NFT or private-payment tools: such a
request is refused before planning (llm.direct_plans.unavailable_request), and any other tool name is refused here.

This module never sees the password or the decrypted key.
"""

# TUNABLE PARAMETERS
MAX_PREPARED_PER_RUN = 1      # one wallet approval per request
HISTORY_ROWS_SHOWN = 10       # "show my transaction history": newest entries listed in the answer

from dataclasses import dataclass, field

from agent.wallet_stub import StubWallet
from core import Address, Wei, chain, parse_address
from executor.models import TransactionHistory
from policy_wallet import assets

from . import tokens
from .policy import from_base, to_base


def _utc(ts) -> str:
    from datetime import datetime, timezone
    try:
        return datetime.fromisoformat(ts).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return "time unknown"


@dataclass(frozen=True)
class WalletHistory(TransactionHistory):
    """get_transaction_history's result: what this wallet's session key broadcast, from the signer's own log (the
    Payments page's local list). No RPC: nothing about the wallet leaves the computer."""

    def __str__(self) -> str:
        items, total = self.page["items"], self.page["index"]["total"]
        if not items:
            return "No transactions from this wallet's session yet."
        lines = [f"{_utc(h.get('confirmed_at'))} · {h['kind']} · {h.get('amount') or '?'}"
                 + (f" to {h['to']}" if h.get("to") else "") for h in items]
        more = f" (newest {len(items)} of {total})" if total > len(items) else ""
        return f"Sent from this wallet{more}:" + "".join("\n" + line for line in lines)


@dataclass
class StarknetWalletAccount(StubWallet):
    """The IcebergAccount as the executor's wallet. own_address = the account contract (where the funds are).

    The signer is a plain attribute, not a dataclass field, so checkpointed graph state never carries it."""

    policy_wallet = True          # duck-typed marker read by executor.node: payments go through the session signer
    chain_id: int = 0
    status: dict = field(default_factory=dict)
    prepared_ids: list = field(default_factory=list)

    @classmethod
    def connect(cls, signer) -> "StarknetWalletAccount":
        return cls.from_status(signer, signer.status())

    @classmethod
    def from_status(cls, signer, s: dict) -> "StarknetWalletAccount":
        """The account from a status the caller already read (the engine caches it: each read is RPC calls)."""
        account = cls(own_address=parse_address(s["wallet"]), chain_id=int(s["chain_id"]), status=dict(s))
        object.__setattr__(account, "_signer", signer)
        return account

    def fresh(self) -> "StarknetWalletAccount":
        """A new account for one graph run (an edit re-runs interpret and must be able to prepare again)."""
        account = type(self)(own_address=self.own_address, contacts=dict(self.contacts),
                             contact_dates=dict(self.contact_dates), chain_id=self.chain_id, status=dict(self.status))
        object.__setattr__(account, "_signer", self.signer)
        return account

    @property
    def signer(self):
        signer = getattr(self, "_signer", None)
        if signer is None:
            raise ValueError("I couldn't reach this wallet's signer, so nothing was done. Reopen the wallet and try again.")
        return signer

    def native_asset(self) -> tuple[str, int]:
        """(symbol, decimals) of the asset send_transaction moves."""
        t = tokens.native(chain.active().key)
        return t.symbol, t.decimals

    def payment_history(self) -> list[dict]:
        """Payments this wallet already sent (its local audit log), for the validator's history checks."""
        from policy_wallet.config import Paths
        from policy_wallet.history import sent_payments
        names = {a: n for n, a in self.contacts.items()}
        out = sent_payments(Paths.audit, *self.native_asset())
        for h in out:
            try:
                h["contact_id"] = names.get(parse_address(h["to"]))
            except ValueError:
                pass
        return out

    def transaction_history(self, address: Address) -> WalletHistory:
        """This wallet's own payments, newest first, from the signer's local log. The log only knows what this app's
        session key sent: another address has no history here."""
        from policy_wallet.config import Paths
        from policy_wallet.history import activity
        if parse_address(str(address)) != parse_address(str(self.own_address)):
            raise ValueError("I can only show this wallet's own transaction history.")
        rows = list(reversed(activity(Paths.audit, self.native_asset()[0])))
        return WalletHistory({"items": rows[:HISTORY_ROWS_SHOWN], "index": {"source": "signer log", "total": len(rows)}})

    def _track(self, prepared):
        self.prepared_ids.append(prepared.payload["pendingId"])
        return prepared

    def _one_only(self) -> None:
        if len(self.prepared_ids) >= MAX_PREPARED_PER_RUN:
            raise ValueError("I prepared only the first transaction: one wallet transaction per request. Ask for the next "
                             "one separately.")

    def discard(self, reason: str = "the request did not finish") -> None:
        """Cancel payments prepared by this run that will never reach approval (e.g. a later step failed)."""
        for pid in self.prepared_ids:
            self.signer.cancel(pid, reason)

    def get_balance(self, address: Address) -> Wei:
        if address != self.own_address:
            raise ValueError("I can only show this wallet's own balance, not another address's.")
        return Wei(to_base(self.signer.status()["balance_eth"]))

    def estimate_transfer_fee(self, to: Address, amount: Wei) -> Wei:
        return Wei(self.signer.estimate_transfer_fee(str(to), amount.value))

    def send_transaction(self, to: Address, amount: Wei, *, fee_condition=None):
        self._one_only()
        # The address book's name for `to` is shown on the approval card; it does not decide who can be paid.
        name = next((n for n, a in self.contacts.items() if a == to), None)
        options = {"fee_condition": fee_condition} if fee_condition is not None else {}
        prepared = self._track(self.signer.prepare_send(str(to), amount.value, name, **options))
        self.would_send.append((to, amount))
        return prepared

    def action(self, name: str, args: dict):
        if name == "get_wallet_limits":
            s, sym = self.signer.status(), self.native_asset()[0]
            parts = [f"{s['per_tx_eth']} {sym} per payment", f"{s['daily_eth']} {sym} per day",
                     f"{s['remaining_today_eth']} {sym} left today",
                     "FROZEN" if s["frozen_offchain"] or s["frozen_onchain"] else "not frozen"]
            return "Wallet limits: " + "; ".join(parts)
        self._one_only()
        if name == "freeze_wallet":
            self.signer.freeze_offchain("agent")
            prepared = self.signer.prepare_pause()
            if prepared is None:
                return "Wallet frozen in this app, and it is already frozen on-chain. Only the owner can unfreeze."
            return self._track(prepared)
        raise ValueError("I couldn't prepare this request correctly, so nothing was done. Try again, or rephrase it.")

    def _decimals(self, symbol: str) -> int:
        try:
            return tokens.token(chain.active().key, symbol).decimals
        except ValueError as e:
            raise ValueError(f"Nothing was done: {e}.") from None

    def asset_action(self, name: str, args: dict):
        """The token tools (core.tool_specs): the account holds the tokens and the session key signs their transfer."""
        if name == "get_token_balance":
            symbol = str(args["asset"]).strip().upper()
            row = next((t for t in self.signer.token_status().get("tokens", []) if t["symbol"] == symbol), None)
            if row is None or row["balance"] is None:
                raise ValueError(f"I couldn't read this wallet's {symbol} balance. Try again in a moment.")
            return f"{row['balance']} {symbol}"
        if name == "estimate_token_transfer_fee":
            symbol = str(args["asset"]).strip().upper()
            units = assets.to_units(number(args["amount"], symbol), self._decimals(symbol))
            fee = self.signer.estimate_token_transfer_fee(symbol, str(args["to"]), units)
            return f"{from_base(fee)} {self.native_asset()[0]}"
        if name == "prepare_send_token":
            # The native asset is a plain payment (send_transaction): the executor reviews a token send only for a
            # token, so the wallet refuses the native asset here.
            native, symbol = self.native_asset()[0], str(args["asset"]).strip().upper()
            if symbol == native:
                raise ValueError(f"Nothing was sent: {native} is this network's own asset, not a token. Ask for it as a "
                                 f"plain payment, e.g. 'send 5 {native} to bob'.")
            self._one_only()
            to = args["to"]
            label = next((n for n, a in self.contacts.items() if a == to), None)
            return self._track(self.signer.prepare_send_token(
                symbol, str(to), assets.to_units(number(args["amount"], symbol), self._decimals(symbol)), label))
        raise ValueError("I couldn't prepare this request correctly, so nothing was done. Try again, or rephrase it.")


def number(amount, symbol: str) -> str:
    """The typed amount without a trailing unit that names the same asset ("0.01 ETH" for ETH -> "0.01"). Any other
    unit stays, so to_units refuses it instead of reading 10 ETH as 10 STRK."""
    text = str(amount).strip()
    head, _, unit = text.rpartition(" ")
    if head and unit.upper() == symbol.upper():
        return head.strip()
    if text.upper().endswith(symbol.upper()) and text[: -len(symbol)].strip().replace(".", "", 1).isdigit():
        return text[: -len(symbol)].strip()
    return text
