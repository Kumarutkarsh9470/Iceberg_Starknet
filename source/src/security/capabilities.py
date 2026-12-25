# TUNABLE PARAMETERS
GRANT_TTL_S = 600          # a grant is valid for this long after it was issued (one request, never carried over)

"""Request-scoped tool capabilities (roadmap 2.3).

Before the planner runs, the words the wallet owner typed (USER segments only: never pasted, attached, fetched or
planner text) are read for which kinds of tool the request needs. The result is a frozen Grant bound to the request
(a digest of those words) with an expiry. Every tool call the executor makes is checked against it; nothing the
planner writes can add a capability, because the grant is computed from the typed words alone and is fixed before
the planner's output exists.

| family | tools | granted when the typed words |
| --- | --- | --- |
| lookup | balances, history, fee estimates, quotes, limits, showing an extraction | always (read-only, local) |
| mail | search_emails, read_email | mention email, inbox, mail or Gmail |
| pay | send_transaction, private_send, prepare_send_token | name a payment verb, or an amount with a unit |
| swap / wrap / lend / mint | the matching prepare_* tools | name that action |
| contacts | save_contact, remove_contact | ask to save, add, remember, remove or forget a contact |
| freeze | freeze_wallet | ask to freeze, lock or pause the wallet |

The recipient and amount of a payment stay bound to the typed words by the label checks and Stage 6, as before;
a capability decides whether a kind of tool may be used for this request at all.
"""
import hashlib
import re
import time
from dataclasses import dataclass

from core import chain
from core.segments import Source
from core.tool_specs import LENDING_ACTIONS

LOOKUP = "lookup"
MAIL, PAY, SWAP, WRAP, LEND, MINT, CONTACTS, FREEZE = "mail", "pay", "swap", "wrap", "lend", "mint", "contacts", "freeze"

FAMILY = {
    **{fn: LOOKUP for fn in ("get_balance", "get_transaction_history", "estimate_transfer_fee", "estimate_token_transfer_fee",
                              "estimate_swap_fee", "get_token_balance", "get_swap_quote", "get_lending_position",
                              "get_wallet_limits", "display_extraction")},
    "search_emails": MAIL, "read_email": MAIL,
    "send_transaction": PAY, "private_send": PAY, "prepare_send_token": PAY,
    "prepare_swap": SWAP, "prepare_wrap_eth": WRAP, "prepare_unwrap_weth": WRAP,
    **{fn: LEND for fn in LENDING_ACTIONS},
    "prepare_mint_nft": MINT,
    "save_contact": CONTACTS, "remove_contact": CONTACTS,
    "freeze_wallet": FREEZE,
}

_W = r"(?<![\w-])(?:{})(?![\w-])"
_UNIT = r"(?:{assets}|weth|tokens?|\$|usd|dollars?|bucks)"   # {assets}: the active chain's asset words (core.chain)
_CUES = {
    MAIL: _W.format(r"e-?mails?|e-?mailed|inbox|mail(?:box|ed)?|gmail|my\s+messages"),
    PAY: (_W.format(r"pay|pays|paying|paid|send|sends|sending|sent|transfer|transfers|transferring|wire|wiring|settle|"
                    r"tip|give|refund|reimburse|remit|forward|shoot|zap|venmo|split|owe|cover|donate|chip\s+in|"
                    r"private(?:ly)?|anonymous(?:ly)?") +
          r"|(?:\d|\b(?:one|two|three|four|five|six|seven|eight|nine|ten|twenty|fifty|hundred|half|quarter)\b)[\d.,\s]*"
          + _UNIT + r"(?![a-z])"),
    SWAP: _W.format(r"swap|swaps|swapping|exchange|convert|trade|buy|sell|quote"),
    WRAP: _W.format(r"wrap|wraps|wrapping|unwrap|unwraps|unwrapping|weth"),
    LEND: _W.format(r"lend|supply|supplies|deposit|deposits|borrow|borrows|repay|repays|withdraw|withdraws|aave|loan|debt"),
    MINT: _W.format(r"mint|mints|minting|nft"),
    CONTACTS: _W.format(r"save|saves|add|adds|remember|store|remove|removes|delete|forget|contacts?|address\s+book"),
    FREEZE: _W.format(r"freeze|frozen|lock\s+(?:my|the)\s+wallet|pause\s+(?:my|the)\s+wallet|emergency"),
}
_RX = {k: chain.spec_pattern(lambda s, v=v: v.replace("{assets}", s.asset_alternation()), re.I) if "{assets}" in v else re.compile(v, re.I)
       for k, v in _CUES.items()}

# What a tool needs from the chain (core.chain capabilities); a tool not listed needs nothing chain-specific.
CHAIN_CAPABILITY = {
    "send_transaction": "send", "prepare_send_token": "send_token", "private_send": "private",
    "prepare_swap": "swap", "get_swap_quote": "swap", "estimate_swap_fee": "swap",
    "prepare_wrap_eth": "wrap", "prepare_unwrap_weth": "wrap",
    **{fn: "lend" for fn in LENDING_ACTIONS}, "get_lending_position": "lend",
    "prepare_mint_nft": "nft", "freeze_wallet": "pause",
}
_CHAIN_WHAT = {"send": "payments are", "send_token": "token payments are", "private": "private payments are", "swap": "swaps are",
               "wrap": "wrapping ETH is", "lend": "lending is", "nft": "NFT minting is", "pause": "freezing the wallet is"}


def _typed(segments) -> list[str]:
    """The owner's typed words: USER segments only (sanitized Segment.text or RawSegment.content)."""
    out = []
    for s in segments:
        if getattr(s, "source", None) != Source.USER:
            continue
        text = getattr(s, "text", None)
        text = getattr(s, "content", None) if text is None else text
        if isinstance(text, str):
            out.append(text)
    return out


def request_digest(segments) -> str:
    """sha256 over the typed (USER) segments, in order: the request a grant is bound to."""
    h = hashlib.sha256()
    for text in _typed(segments):
        h.update(text.encode("utf-8") + b"\x00")
    return h.hexdigest()


@dataclass(frozen=True)
class Grant:
    request: str
    families: frozenset
    issued: float
    expires: float

    def covers(self, fn: str) -> bool:
        return FAMILY.get(fn) in self.families


def issue(segments, now: float | None = None) -> Grant:
    """The grant for this request, from the owner's typed words only."""
    now = time.time() if now is None else now
    typed = " ".join(_typed(segments))
    families = {LOOKUP} | {family for family, rx in _RX.items() if rx.search(typed)}
    return Grant(request_digest(segments), frozenset(families), now, now + GRANT_TTL_S)


_WHAT = {MAIL: "read your email", PAY: "send a payment", SWAP: "swap tokens", WRAP: "wrap or unwrap ETH",
         LEND: "use lending", MINT: "mint an NFT", CONTACTS: "change your address book", FREEZE: "freeze the wallet"}
_OUTCOME = {MAIL: "I didn't read your email", CONTACTS: "Nothing was changed in your address book"}


def refusal(grant: Grant | None, fn: str, segments, now: float | None = None) -> tuple[str, str] | None:
    """(shown to the user, technical detail) when `fn` may not run for this request, else None."""
    now = time.time() if now is None else now
    family = FAMILY.get(fn)
    if family is None:
        return ("Nothing was done: I couldn't prepare this request correctly. Try again, or rephrase it.",
                f"capability: no family for tool {fn!r}")
    needs = CHAIN_CAPABILITY.get(fn)
    if needs is not None and not chain.has(needs):
        spec = chain.active()
        return (f"Nothing was done: {_CHAIN_WHAT.get(needs, needs + ' is')} not available on {spec.name} in this version.",
                f"capability: {fn} needs chain capability {needs!r}; {spec.key} has {sorted(spec.capabilities)}")
    if grant is None or grant.request != request_digest(segments):
        return ("Nothing was done: this step was not authorised for your request. Try again.",
                f"capability: no grant for this request ({fn})")
    if now > grant.expires:
        return ("Nothing was done: the request took too long and its authorisation ended. Send it again.",
                f"capability: grant expired ({fn})")
    if family not in grant.families:
        outcome = _OUTCOME.get(family, "Nothing was done")
        return (f"{outcome}: your message didn't ask me to {_WHAT.get(family, family)}. If you want that, say so.",
                f"capability: {fn} needs {family!r}; granted {sorted(grant.families)}")
    return None
