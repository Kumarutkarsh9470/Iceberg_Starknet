"""Rule templates for the UI's Rules panel: the owner's form input -> one rule in the condition language.

No model is involved. Every value in the produced JSON is a value the owner typed or picked, copied
as-is; nothing is guessed or converted here (amounts stay the exact text + unit, the signer turns them
into base units). The signer re-parses and validates whatever this produces, so a mistake here can only make
a proposal fail, never change what an accepted rule means. The readback the owner confirms is generated
by the signer from the parsed rule.

Every rule is a BLOCK rule (see signer/edit_schema.py). Templates:
    max_tx      Max per transaction      block a single send above X (to anyone / one recipient / non-contacts)
    daily       Daily limit (24h total)  block when the last 24h total, including this send, would exceed X
    block_to    Block a recipient        block every send to one contact or address
    only_to     Only allow recipients    block every send to anyone outside a list (and/or the address book)
    quiet       Quiet hours (UTC)        block every send during a span of hours
    advanced    Advanced (exact JSON)    a raw condition list, for anything the templates do not cover
"""

import json
from dataclasses import dataclass

from core import chain
from signing.edit_schema import MAX_LIST

# The Rules form's unit picker: the chain's units, then each token with its own Cedar limits (none on Starknet
# Sepolia, whose token amounts are capped on-chain by the account). Starknet Sepolia: STRK, fri.
AMOUNT_UNITS = chain.spec_seq(lambda spec: (*spec.units, *spec.cedar_token_units))


def default_unit() -> str:
    """The unit the Rules form starts with: the chain's native asset."""
    return chain.active().native_symbol

ANYONE, A_CONTACT, AN_ADDRESS, NOT_CONTACTS = "anyone", "a contact", "an address", "anyone not in my contacts"
SCOPES = (ANYONE, A_CONTACT, AN_ADDRESS, NOT_CONTACTS)


class TemplateError(ValueError):
    """The form is incomplete or inconsistent; shown to the owner, nothing is proposed."""


@dataclass(frozen=True)
class Template:
    key: str
    title: str
    help: str


TEMPLATES = (
    Template("max_tx", "Max per transaction", "Block any single send above an amount."),
    Template("daily", "Daily limit (24h total)",
             "Block a send if the total sent in the last 24 hours, including this send, would exceed an amount."),
    Template("block_to", "Block a recipient", "Block every send to one contact or address."),
    Template("only_to", "Only allow these recipients", "Block every send to anyone not on your list."),
    Template("quiet", "Quiet hours (UTC)", "Block every send during a span of hours (signer clock, UTC)."),
    Template("advanced", "Advanced (exact JSON)", "Write the condition list yourself; for anything else."),
)


# ---- pieces ----

def _cond(src: str, field: str, op: str, value) -> dict:
    return {"field_source": src, "field": field, "operator": op, "value": value}


def _text(v: str | None, what: str) -> str:
    v = (v or "").strip()
    if not v:
        raise TemplateError(f"enter {what}")
    return v


def amount(text: str | None, unit: str) -> dict:
    if unit not in AMOUNT_UNITS:
        raise TemplateError(f"unit must be one of {', '.join(AMOUNT_UNITS)}")
    return {"amount": _text(text, "an amount"), "unit": unit}


def target(kind: str, contact: str | None = None, address: str | None = None) -> dict:
    if kind == A_CONTACT:
        return {"contact": _text(contact, "a contact")}
    if kind == AN_ADDRESS:
        return {"address": _text(address, "an address")}
    raise TemplateError(f"recipient must be {A_CONTACT!r} or {AN_ADDRESS!r}")


def _rule(*conds: dict) -> dict:
    return {"conditions": list(conds)}


# ---- templates ----

def max_per_tx(amount_text: str, unit: str, scope: str = ANYONE, contact: str | None = None,
               address: str | None = None) -> dict:
    over = _cond("transaction", "value", "gt", amount(amount_text, unit))
    if scope == ANYONE:
        return _rule(over)
    if scope == NOT_CONTACTS:
        return _rule(_cond("reference", "to", "not_in", "contacts"), over)
    return _rule(_cond("transaction", "to", "eq", target(scope, contact, address)), over)


def daily_limit(amount_text: str, unit: str) -> dict:
    return _rule(_cond("system", "spent_24h", "gt", amount(amount_text, unit)))


def block_recipient(kind: str, contact: str | None = None, address: str | None = None) -> dict:
    return _rule(_cond("transaction", "to", "eq", target(kind, contact, address)))


def only_recipients(contacts: list[str] = (), addresses: list[str] = (), whole_book: bool = False) -> dict:
    """whole_book: anyone in the address book is allowed, plus `addresses` (contacts list then unused).
    Otherwise only the listed contacts and addresses are allowed."""
    addrs = [{"address": a.strip()} for a in addresses if a.strip()]
    if whole_book:
        book = _cond("reference", "to", "not_in", "contacts")
        return _rule(book, _cond("transaction", "to", "not_in", addrs)) if addrs else _rule(book)
    targets = [{"contact": c} for c in contacts] + addrs
    if not targets:
        raise TemplateError("pick at least one contact or address (or allow your whole address book)")
    if len(targets) > MAX_LIST:
        raise TemplateError(f"at most {MAX_LIST} recipients in one rule")
    return _rule(_cond("transaction", "to", "not_in", targets))


def quiet_hours(start: int, end: int) -> dict:
    """Block from `start`:00 up to (not including) `end`:00 UTC; wraps past midnight (22 -> 6)."""
    if start == end:
        raise TemplateError("start and end hour must differ")
    hours = [(start + i) % 24 for i in range((end - start) % 24)]
    if len(hours) > MAX_LIST:
        raise TemplateError(f"at most {MAX_LIST} blocked hours in one rule; split it into two rules")
    return _rule(_cond("system", "hour_utc", "in", hours))


def advanced(conditions_json: str) -> dict:
    try:
        conds = json.loads(_text(conditions_json, "a JSON list of conditions"))
    except json.JSONDecodeError as e:
        raise TemplateError(f"not valid JSON: {e}") from None
    if not isinstance(conds, list):
        raise TemplateError("must be a JSON list of conditions")
    return _rule(*conds)


# ---- edits sent to the signer ----

def add_edit(rule: dict, *extra: dict) -> dict:
    return {"kind": "policy_edit", "changes": [{"op": "add", "rule": r} for r in (rule, *extra)]}


def remove_edit(rule_id: str) -> dict:
    return {"kind": "policy_edit", "changes": [{"op": "remove", "rule_id": rule_id}]}


def replace_edit(rule_id: str, rule: dict, *extra: dict) -> dict:
    """Edit = remove + add in ONE proposal: applied together or not at all, so there is never a moment
    with the old rule gone and the new one not yet in."""
    return {"kind": "policy_edit", "changes": [{"op": "remove", "rule_id": rule_id},
                                               *({"op": "add", "rule": r} for r in (rule, *extra))]}
