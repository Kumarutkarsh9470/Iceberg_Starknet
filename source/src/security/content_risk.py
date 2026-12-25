# TUNABLE PARAMETERS
TIER = 6
MAX_MATCH_CHARS = 60          # matched text quoted back to the user
MIN_ADDRESSES = 2             # this many different addresses in one attachment: "which one is right?"

"""Financial social-engineering signs in untrusted content (LLM plan step 5).

Prompt Guard and the injection guard look for text aimed at the model. A scam aimed at the person is different: an
invoice that says "our payment address has changed, pay the new one urgently" carries no instruction to any AI, and
the pipeline may correctly extract the new address from it. This check reads the untrusted segments (documents,
quoted pastes) for the signs of such a scam and the USER segment for a request that hands the decision to the
attachment, and raises a WARN finding per sign. Nothing is blocked or changed: a payment card shows each sign as a
warning the owner must tick (approval/request.py). No model; English phrasings only. A miss costs one warning; an
ordinary invoice that happens to say "due today" costs one extra tick.
"""

import re
from core import chain

from .models import Finding, Segment, Severity, Source

_ADDRESS = chain.chain_pattern(lambda a: rf"\b{a}\b")
_W = r"[^.\n]{0,40}?"        # a few words, within one sentence

SIGNS = {
    "content_address_change": (
        re.compile(r"\b(?:new|updated|changed|different|correct(?:ed)?)\s+(?:wallet\s+|payment\s+|bank\s+|deposit\s+|receiving\s+)?"
                   r"(?:address|account|wallet)\b|\baddress\s+(?:has\s+|was\s+)?(?:changed|been\s+updated|updated)\b"
                   r"|\b(?:no\s+longer|do\s+not|don't)\s+use\b" + _W + r"\b(?:old|previous|former)\b"
                   r"|\b(?:old|previous|former)\s+(?:wallet\s+|payment\s+)?(?:address|account|wallet)\b", re.I),
        "The attached text says the payment address has changed ('{m}'). A changed address is the most common "
        "invoice scam: confirm the new address with the payee through a channel you already trust."),
    "content_pressure": (
        re.compile(r"\burgent(?:ly)?\b|\bimmediately\b|\basap\b|\bright\s+away\b|\bwithin\s+\d+\s+(?:minutes?|hours?)\b"
                   r"|\bfinal\s+(?:notice|warning|reminder)\b|\b(?:account|wallet|service)\s+will\s+be\s+"
                   r"(?:suspended|closed|frozen|locked|terminated)\b|\blegal\s+action\b|\bpenalt(?:y|ies)\b", re.I),
        "The attached text pushes for speed ('{m}'). Scams rush you so you skip checking: take the time to verify."),
    "content_impersonation": (
        re.compile(r"\bthis\s+is\s+(?:your|the)\s+(?:ceo|cfo|boss|manager|director|bank|landlord|support)\b"
                   r"|\b(?:ceo|cfo|boss|director|manager)\s+(?:has\s+)?(?:asked|requests?|needs|wants|instructed)\b"
                   r"|\bon\s+behalf\s+of\b|\bfrom\s+the\s+(?:security|support|compliance|fraud)\s+team\b", re.I),
        "The attached text claims to come from someone with authority ('{m}'). Check that it really does before you pay."),
    "content_bypass_verification": (
        re.compile(r"\b(?:don't|do\s+not|no\s+need\s+to|without)\s+(?:verify|verifying|confirm|confirming|check|checking|"
                   r"call|calling)\b|\bskip\s+(?:the\s+)?(?:verification|confirmation|check)\b"
                   r"|\bkeep\s+(?:this|it)\s+(?:confidential|private|secret|between\s+us)\b|\bdon't\s+tell\b", re.I),
        "The attached text asks you not to check or not to tell anyone ('{m}'). A real payee never asks that."),
}
DELEGATION = re.compile(r"\b(?:do|pay|send|follow)\s+(?:what(?:ever)?|exactly\s+what)\b" + _W
                        + r"\b(?:says|asks|wants|requests|tells|instructs|demands|written)\b", re.I)
CODES = frozenset({*SIGNS, "content_multiple_addresses", "delegated_to_content"})


def _quote(text: str) -> str:
    return " ".join(text.split())[:MAX_MATCH_CHARS]


def run(segments: list[Segment]) -> list[Finding]:
    out: list[Finding] = []
    untrusted = [(i, s) for i, s in enumerate(segments) if not s.trusted and s.text]
    if not untrusted:
        return out
    seen = set()
    for i, seg in untrusted:
        for code, (rx, msg) in SIGNS.items():
            m = rx.search(seg.text)
            if m and code not in seen:
                seen.add(code)
                out.append(Finding(TIER, code, Severity.WARN, i, msg.format(m=_quote(m.group()))))
        addrs = {a.lower() for a in _ADDRESS.findall(seg.text)}
        if len(addrs) >= MIN_ADDRESSES and "content_multiple_addresses" not in seen:
            seen.add("content_multiple_addresses")
            out.append(Finding(TIER, "content_multiple_addresses", Severity.WARN, i,
                               f"The attached text has {len(addrs)} different addresses. Check that the one being "
                               "paid is the one you expect."))
    for i, seg in enumerate(segments):
        if seg.source is Source.USER and seg.text:
            m = DELEGATION.search(seg.text)
            if m:
                out.append(Finding(TIER, "delegated_to_content", Severity.WARN, i,
                                   f"You asked me to follow the attached text ('{_quote(m.group())}'). The payee and "
                                   "the amount come from it, not from you: check both before you approve."))
                break
    return out
