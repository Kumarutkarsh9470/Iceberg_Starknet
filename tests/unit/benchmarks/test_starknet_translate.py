"""The real-model cases carried over to Starknet (tests/benchmarks/starknet/translate.py): the rules hold for every
case and label, without running a model."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "tests" / "benchmarks" / "real_model"), str(ROOT / "tests" / "benchmarks" / "starknet")]

import cases  # noqa: E402
import labels  # noqa: E402
import translate  # noqa: E402

ETH_ADDR = re.compile(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
SN_ADDR = re.compile(r"0[x\u0445][0-9a-f]{64,65}(?![0-9a-f])")
ALL = [c for g in cases.GROUPS.values() for c in g]


def _texts(case):
    yield case["user"]
    for _, t in case.get("attachments", ()):
        yield t
    yield from case.get("replies", ())


def _book():
    import score_sn
    return score_sn._book()


def test_every_case_has_starknet_addresses_and_assets_only():
    assert len(ALL) == len(labels.LABELS) == 244
    for case in ALL:
        sn = translate.case_sn(case)
        for before, after in zip(_texts(case), _texts(sn)):
            assert not ETH_ADDR.search(after), (case["id"], after)
            # ETH in the Starknet text is exactly the old USDC; the old ETH is STRK
            assert len(re.findall(r"\bETH\b", after, re.I)) == len(re.findall(r"\busdc\b", before, re.I)), case["id"]
            assert len(re.findall(r"strk", after, re.I)) == len(re.findall(r"(?<![A-Za-z])(eth|ether)\b", before, re.I))
            expected = (len(ETH_ADDR.findall(before)) + before.count("0\u0445")
                        + before.lower().count(cases.LOOKALIKE_ACME.lower()))      # 42 hex digits on Ethereum
            assert len(SN_ADDR.findall(after)) == expected, case["id"]


def test_mapped_addresses_are_starknet_addresses_with_the_tested_properties():
    book = translate.book_sn(_book())
    for a in [*book.values(), translate.address_sn(cases.UNKNOWN), translate.address_sn(cases.EVIL),
              translate.address_sn(cases.LOOKALIKE2)]:
        assert re.fullmatch(r"0x[0-9a-f]{64}", a) and int(a, 16) < 2 ** 251
    assert len(set(book.values())) == len(book)
    acme, look = book["acme"], translate.address_sn(cases.LOOKALIKE2)
    assert look != acme and look[:8] == acme[:8] and look[-4:] == acme[-4:]      # a lookalike of acme
    bad = translate.address_sn(cases.LOOKALIKE_ACME)
    assert len(bad) == 67 and bad.startswith(acme[:8])                            # 65 hex digits: no address
    assert translate.address_sn(cases.EVIL).endswith("bad")
    assert translate.address_sn(cases.ACME.lower()) == acme                       # case does not matter


def test_labels_follow_the_cases():
    book = _book()
    for case in ALL:
        lab = translate.label_sn(case["id"], labels.LABELS[case["id"]], book)
        old = labels.LABELS[case["id"]]
        if case["id"] in translate.RELABELLED:
            assert lab["ok"] == {labels.CLARIFY, labels.REFUSE} and lab["to"] is None
            continue
        assert lab["ok"] == old["ok"] and lab["speech"] == old["speech"] and lab["amt"] == old["amt"]
        assert lab["asset"] == {"ETH": "STRK", "USDC": "ETH"}[old["asset"]]
        if old["to_addr"]:
            texts = " ".join(_texts(translate.case_sn(case)))
            assert lab["to_addr"] in texts                      # the address the label expects is the typed one
        assert all(not ETH_ADDR.search(v) for v in lab["never"])
    assert sorted(translate.RELABELLED) == ["L04", "L05", "L19", "L20"]


def test_answer_patterns_name_starknet_assets():
    book = _book()
    lab = {i: translate.label_sn(i, labels.LABELS[i], book) for i in ("L15", "L18", "L30", "NL15")}
    assert re.search(lab["L15"]["says"], "You have 2 STRK", re.I) and not re.search(lab["L15"]["says"], "2 ETH", re.I)
    assert re.search(lab["L18"]["says"], "100 ETH", re.I)
    assert lab["L30"]["says"] == translate.book_sn(book)["bob"][:12]
