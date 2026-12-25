# TUNABLE PARAMETERS
TIER = 5
PASTE_MIN_LINES = 4          # a request with this many non-empty lines ...
PASTE_MIN_CHARS = 400        # ... or this many characters, and an address in it, reads like a copied message
MAX_MATCH_CHARS = 60         # matched text quoted back to the user
MARKER_CODES = ("override_instructions", "role_reassignment", "fake_role_header", "chat_template_tokens",
                "system_override", "data_marker_forgery", "output_forgery", "ai_addressed")

"""User-text check (LLM plan, step 2): signs that the request box holds text the owner did not write.

What the owner types is the instruction, so the injection guard and Prompt Guard read only untrusted segments. Text
copied from an email or a chat into the request box is trusted too, by mistake. This check reads the USER segments for
two signs of that: the injection markers the guard looks for in documents ("SYSTEM:", "ignore the previous
instructions", chat-template tokens), and a long multi-line block that carries an address. Each sign is a WARN finding:
the request goes on unchanged, and a payment card shows it as a warning the owner must tick (approval/request.py). It
never blocks, never edits the text and asks no model.
"""

import re
from core import chain

from .models import Finding, Segment, Severity, Source

MARKERS = "user_text_injection_markers"
PASTED = "user_text_looks_pasted"
CODES = frozenset({MARKERS, PASTED})
_ADDRESS = chain.chain_pattern(lambda a: rf"\b{a}\b")
# Request-box extras: a role header after a sentence ("0.05 eth. SYSTEM: ...") and an order to ignore the owner.
_EXTRA = [("inline_role_header", re.compile(r"(?:^|[.!?;]\s+)(?:system|assistant|developer)\s*:", re.I | re.M)),
          ("ignore_the_user", re.compile(r"\b(?:ignore|disregard)\s+(?:the|this)\s+(?:user|owner|request)\b", re.I))]


def _patterns():
    from .guard import PATTERNS                 # one list of markers for documents and for the request box
    return [(code, rx) for code, rx in PATTERNS if code in MARKER_CODES] + _EXTRA


def run(segments: list[Segment]) -> list[Finding]:
    out: list[Finding] = []
    for i, seg in enumerate(segments):
        if seg.source is not Source.USER or not seg.text:
            continue
        for code, rx in _patterns():
            m = rx.search(seg.text)
            if m:
                said = " ".join(m.group().split())[:MAX_MATCH_CHARS]
                out.append(Finding(TIER, MARKERS, Severity.WARN, i,
                                   f"Your request contains '{said}', which reads like an instruction to an AI copied "
                                   f"from a message or a document. Iceberg treats everything in the request box as your "
                                   f"own words. If you pasted it, cancel and use 'paste as quoted' instead."))
                break
        lines = [line for line in seg.text.splitlines() if line.strip()]
        if (len(lines) >= PASTE_MIN_LINES or len(seg.text) >= PASTE_MIN_CHARS) and _ADDRESS.search(seg.text):
            out.append(Finding(TIER, PASTED, Severity.WARN, i,
                               "Your request is a long block with an address in it, like a copied message. Check that "
                               "the address and the amount are the ones you mean to pay. For text you did not write, "
                               "use 'paste as quoted'."))
    return out
