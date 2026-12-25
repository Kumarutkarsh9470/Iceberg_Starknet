"""Tier 4: provenance (trust labels).

The caller labels every segment with its Source. Only USER text may supply action arguments; the
verify node enforces that by requiring every extracted span to sit inside a USER segment.

Prompt-injection detection lives in agent/injection (the next graph node), not here.
"""

import re
from core import chain

from .models import Finding, Segment, Severity, Source

TIER = 4

_ADDRESS = chain.chain_pattern(lambda a: rf"\b{a}\b")


def run(segments: list[Segment]) -> list[Finding]:
    findings: list[Finding] = []

    if not any(s.source is Source.USER for s in segments):
        findings.append(Finding(TIER, "no_user_segment", Severity.REJECT, -1, "request has no USER text"))

    for i, seg in enumerate(segments):
        if seg.trusted:
            continue
        addrs = _ADDRESS.findall(seg.text)
        if addrs:
            # Not an error: the user may paste an address on purpose. verify/approve must show where it came from.
            findings.append(Finding(TIER, "address_in_untrusted", Severity.INFO, i, f"{seg.source.value}: {len(addrs)} address(es)"))

    return findings