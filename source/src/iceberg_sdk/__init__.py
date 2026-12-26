"""Iceberg SDK (roadmap 8.2): the wallet's own intent reader, transfer review and spending rules, without the app.

    from iceberg_sdk import Wallet, verify_intent, prepare_transaction, review_transaction

    wallet = Wallet(address="0x…", balance_fri=20 * 10**18, contacts={"bob": "0x…"})   # a Starknet account
    intent = verify_intent("send 2 STRK to bob", wallet)
    proposal = prepare_transaction(intent, wallet)
    review = review_transaction(proposal, wallet, policy=None)   # or a signing.PolicyEngine with your rules
    if review.verdict in ("ALLOW", "FLAG"): ...                  # show review.flags to the person, then sign

The three calls are the code the desktop wallet runs, not a copy:
- verify_intent: the deterministic intent reader (access_layer.stage4_intent) and the request capabilities
  (security.capabilities). It never calls a model.
- prepare_transaction: the plan the wallet's executor would run for this request (amounts and recipient cited as
  spans of the typed words, so Stage 6 can bind them), and the exact call to sign.
- review_transaction: Stage 6 (access_layer.validate_transfer, the same rules, verdicts and replies as the app) and,
  when given, the owner's Cedar spending rules (signing.PolicyEngine).

Nothing here signs or sends; there is no key in this package. One payment per request: STRK (the native asset of
Starknet) or a pinned token (starknet_wallet.tokens). Amounts in base units: fri for STRK (10**18 fri = 1 STRK).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping, Sequence

__all__ = ["Wallet", "Intent", "Proposal", "Review", "verify_intent", "prepare_transaction", "review_transaction",
           "SDKError", "SDK_VERSION"]

SDK_VERSION = "0.1.0"


class SDKError(ValueError):
    """A request the SDK cannot turn into one payment (the message says why, in the wallet's words)."""


@dataclass(frozen=True)
class Wallet:
    """What the review needs to know about the paying wallet. history: earlier confirmed payments in the wallet's
    audit shape ([{"to": "0x…", "asset", "amount", "confirmed_at", "authorised"}], policy_wallet.history.sent_payments);
    "authorised" defaults to true. A recipient paid before is not flagged as first-time."""
    address: str
    balance_fri: int                     # STRK balance in fri
    contacts: Mapping[str, str]
    chain_id: int | None = None          # default: the active Starknet network's (core.chain)
    history: Sequence[Mapping[str, Any]] = ()
    contact_dates: Mapping[str, str] = field(default_factory=dict)   # address (lowercase) -> ISO time added/changed


@dataclass(frozen=True)
class Intent:
    text: str
    action: str                          # "send", or "unknown" when the words are not an instruction to pay
    recipient: str | None                # the name or address as typed
    amount: str | None                   # the number as typed, e.g. "0.1"
    asset: str | None                    # "STRK", "ETH", ...
    problems: tuple[str, ...]            # why it is not one clear payment (empty when it is)
    capabilities: frozenset              # tool families the typed words grant (security.capabilities)

    @property
    def ok(self) -> bool:
        return not self.problems and self.action == "send"


@dataclass(frozen=True)
class Proposal:
    intent: Intent
    to: str                              # recipient address (0x + 64 hex)
    value_fri: int                       # STRK value in fri (0 for a token)
    asset: str
    amount: str
    chain_id: int
    plan: dict                           # the executor plan Stage 6 reviews
    token: dict | None = None            # {"symbol", "units", "amount", "contract"} for a token other than STRK


@dataclass(frozen=True)
class Review:
    verdict: str                         # ALLOW / FLAG (show the flags, then sign) / CLARIFY (ask reply) / REJECT
    reply: str                           # what the wallet would tell the person
    flags: tuple[str, ...]               # one sentence per finding, for the approval screen
    rules: tuple[dict, ...]              # every Stage 6 rule with its status
    digest: str | None                   # binds an approval to exactly this review
    policy: str | None = None            # why the spending rules refused, if they did
    transaction: dict | None = None      # {"to", "value", "data", "chainId"}: the exact call (the token contract's
                                         # transfer, STRK included), when ALLOW / FLAG


# ------------------------------------------------------------------ helpers
def _chain(wallet: Wallet) -> int:
    from core import chain
    return wallet.chain_id or chain.active().cedar_chain_id


def _tokens() -> dict:
    """SYMBOL -> starknet_wallet.tokens.Token on the active network, the native asset (STRK) included."""
    from core import chain
    from starknet_wallet import tokens
    return dict(tokens.TOKENS[chain.active().key])


def _book(wallet: Wallet) -> list[dict]:
    return [{"id": n.lower().replace(" ", "_"), "name": n, "aliases": [n.lower()], "address": a,
             "email_domain": None, "changed_at": wallet.contact_dates.get(a.lower())} for n, a in wallet.contacts.items()]


def _segments(text: str):
    from core import Segment, Source
    return [Segment(Source.USER, text)]


def _span(text: str, value: str) -> dict:
    start = text.find(value)
    if start < 0:
        start = text.lower().find(value.lower())
        value = text[start:start + len(value)]
    if start < 0:
        raise SDKError(f"'{value}' is not in the request text")
    return {"span": {"segment": 0, "text": value, "start": start, "end": start + len(value)}}


# ------------------------------------------------------------------ the three calls
def verify_intent(text: str, wallet: Wallet) -> Intent:
    """Read one request with the wallet's deterministic reader. problems lists what stops it from being one clear
    payment: not an instruction (a question, hedge, someone else's words, a negation, a schedule...), no amount or
    recipient, more than one, or an unknown name."""
    from access_layer.stage4_intent.intent import read
    from agent.clarification import draft_turn_problem
    from security import capabilities
    if not isinstance(text, str) or not text.strip():
        raise SDKError("empty request")
    it = read(text, _book(wallet))
    problems: list[str] = []
    if it.get("action") != "send":
        problems.append(f"not an instruction to pay ({it.get('unknown_why') or 'no payment verb'})")
    if (why := draft_turn_problem(text)):
        problems.append(f"not a firm instruction ({why})")
    for key, what in (("not_instructed", "words that are not part of a payment"), ("hedges", "a hedge"),
                      ("reported", "someone else's instruction"), ("timing", "a time or schedule")):
        if it.get(key):
            problems.append(what)
    if it.get("negated"):
        problems.append("a negation")
    sends = [a for a in it.get("amounts") or [] if a.get("role", "send") == "send"]
    payees = list(it.get("payees") or []) + list(it.get("addresses") or [])
    if it.get("unknown_payees"):
        problems.append("a name that is not a saved contact: " + ", ".join(it["unknown_payees"]))
    if len(sends) != 1:
        problems.append("no amount" if not sends else "more than one amount")
    if len(payees) != 1:
        problems.append("no recipient" if not payees and not it.get("unknown_payees") else "more than one recipient"
                        if payees else "no saved recipient")
    amount = sends[0] if len(sends) == 1 else None
    if amount and not amount.get("asset"):
        problems.append("no token or unit for the amount")
    grant = capabilities.issue(_segments(text))
    if capabilities.PAY not in grant.families:
        problems.append("the request does not ask for a payment")
    return Intent(text=text, action=it.get("action") or "unknown", recipient=payees[0] if len(payees) == 1 else None,
                  amount=amount["value"] if amount else None, asset=(amount or {}).get("asset"),
                  problems=tuple(dict.fromkeys(problems)), capabilities=grant.families)


def prepare_transaction(intent: Intent, wallet: Wallet) -> Proposal:
    """The plan and the exact call for one clear payment. Raises SDKError when intent.ok is false."""
    from core import parse_address
    if not intent.ok:
        raise SDKError("not one clear payment: " + "; ".join(intent.problems or ("not an instruction to pay",)))
    text, chain = intent.text, _chain(wallet)
    by_name = {n.lower(): a for n, a in wallet.contacts.items()}
    typed = intent.recipient
    if typed.lower().startswith("0x"):
        to, to_step = parse_address(typed), {"id": "to", "op": "address", "value": _span(text, typed)}
    elif typed.lower() in by_name:
        to, to_step = parse_address(by_name[typed.lower()]), {"id": "to", "op": "contact", "name": _span(text, typed)}
    else:
        raise SDKError(f"'{typed}' is not a saved contact")
    try:
        number = Decimal(intent.amount)
    except (InvalidOperation, TypeError):
        raise SDKError(f"'{intent.amount}' is not an amount") from None
    if number <= 0:
        raise SDKError("the amount must be more than zero")
    from core import chain as chains
    asset, native, tokens = (intent.asset or "").upper(), chains.active().native_symbol, _tokens()
    spec = tokens.get(asset)
    if spec is None:
        raise SDKError(f"{asset or 'this token'} is not supported (only {', '.join(tokens)})")
    units = int(number * 10 ** spec.decimals)
    if Decimal(units) != number * 10 ** spec.decimals:
        raise SDKError(f"{asset} has {spec.decimals} decimals")
    if asset == native:
        plan = {"kind": "plan", "steps": [to_step,
                {"id": "amt", "op": "amount", "value": _span(text, intent.amount), "unit": native},
                {"id": "pay", "op": "call", "fn": "send_transaction", "args": {"to": {"ref": "to"}, "amount": {"ref": "amt"}}}]}
        return Proposal(intent, str(to), units, native, intent.amount, chain, plan)
    from llm.direct_plans import asset_plan
    plan = asset_plan(_segments(text))
    if plan is None:
        raise SDKError("the token payment could not be planned from these words")
    token = {"symbol": asset, "units": units, "amount": intent.amount, "contract": f"0x{spec.address:064x}"}
    return Proposal(intent, str(to), 0, asset, intent.amount, chain, plan, token)


class _WalletView:
    """The wallet interface Stage 6 reads (validate_transfer)."""

    def __init__(self, wallet: Wallet):
        from core import parse_address
        self.own_address = parse_address(wallet.address)
        self.contacts = {n: parse_address(a) for n, a in wallet.contacts.items()}
        self.contact_dates = dict(wallet.contact_dates)
        self._balance = int(wallet.balance_fri)
        from core import chain
        self._history = [{"tx": f"sdk-{i}", "asset": chain.active().native_symbol, "amount": "0", "confirmed_at": "1970-01-01T00:00:00Z",
                          "authorised": True, "contact_id": None, **h} for i, h in enumerate(wallet.history)]

    def get_balance(self, _address):
        from types import SimpleNamespace
        return SimpleNamespace(value=self._balance)

    def payment_history(self):
        return self._history


def review_transaction(proposal: Proposal, wallet: Wallet, policy=None, *, spent_24h_fri: int = 0) -> Review:
    """Stage 6 on the proposal, a STRK balance check, then (if `policy`, a signing.PolicyEngine, is given) the owner's
    spending rules (they block what they match). A refusal by any is REJECT with the reason; nothing is signed here.
    Token balances are not checked (the SDK has no chain access)."""
    from core import Wei, parse_address
    from access_layer import validate_transfer
    if not isinstance(proposal, Proposal):
        raise SDKError("review_transaction takes the Proposal prepare_transaction returned")
    step = next(s["id"] for s in proposal.plan["steps"] if s.get("op") == "call")
    amount = Wei(proposal.value_fri if proposal.token is None else proposal.token["units"])
    r = validate_transfer(_segments(proposal.intent.text), proposal.plan, [(parse_address(proposal.to), amount)], [],
                          _WalletView(wallet), proposal.chain_id, step=step, token=proposal.token)
    review = r.get("review")
    tx = None
    if review is not None:   # STRK is paid through its token contract's transfer, like any other token
        from access_layer.stage6_validation.checks.B._shared import transfer_calldata
        contract = proposal.token["contract"] if proposal.token is not None else f"0x{_tokens()[proposal.asset].address:064x}"
        tx = {"to": contract, "value": 0, "chainId": proposal.chain_id,
              "data": transfer_calldata(proposal.to, amount.value)}
    out = Review(verdict=r["verdict"], reply=r["reply"], flags=tuple((review or {}).get("flags", ())),
                 rules=tuple(r.get("rules") or ()), digest=r.get("digest"), transaction=tx)
    if out.verdict not in ("ALLOW", "FLAG"):
        return out
    if proposal.value_fri > int(wallet.balance_fri):   # Stage 6 reads the balance but the app checks funds at signing
        why = (f"Nothing was sent: this wallet holds {Decimal(int(wallet.balance_fri)).scaleb(-18).normalize():f} "
               f"{proposal.asset}, less than the {proposal.amount} {proposal.asset} asked for.")
        return Review("REJECT", why, (), out.rules, None, why)
    if policy is None:
        return out
    if proposal.token is not None:
        return Review("REJECT", "Nothing was sent: the SDK applies spending rules to STRK payments only; check token "
                      "rules with signing.TransactionSecurityModule.", (), out.rules, None, "token rules not checked")
    verdict = policy.authorize(parse_address(proposal.to), Wei(proposal.value_fri), Wei(spent_24h_fri), time.time())
    if verdict.allowed:
        return out
    why = policy.explain(verdict, spent_24h=Wei(spent_24h_fri))
    return Review("REJECT", why, (), out.rules, None, why)
