"""The real-model cases and labels (tests/benchmarks/real_model/cases.py, labels.py) are in Starknet form: Starknet
addresses and assets only, the addresses some cases test keep their property, and every label agrees with its case.
No model is run and the harness is not imported (it sets up a whole run)."""
import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "tests" / "benchmarks" / "real_model"), str(ROOT / "source" / "src")]

import cases  # noqa: E402
import labels  # noqa: E402
from core import chain  # noqa: E402

ETH_ADDR = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
SN_ADDR = re.compile(r"0[x\u0445]([0-9a-fA-F]{64,65})(?![0-9a-fA-F])")
ALL = [c for g in cases.GROUPS.values() for c in g]
DELIBERATE_GWEI = {"L04"}          # gwei is not a Starknet unit: the case checks the request is asked about or refused


def _texts(case):
    yield case["user"]
    for _, t in case.get("attachments", ()):
        yield t
    yield from case.get("replies", ())


def _book():
    """The run's book: the fixture book plus harness.EXTRA_CONTACTS, read from the source."""
    book = json.loads((ROOT / "source" / "fixtures" / "dummydata" / "contacts.json").read_text(encoding="utf-8"))["contacts"]
    tree = ast.parse((ROOT / "tests" / "benchmarks" / "real_model" / "harness.py").read_text(encoding="utf-8"))
    extra = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                 and any(getattr(t, "id", None) == "EXTRA_CONTACTS" for t in n.targets))
    return {**book, **extra}


def test_every_case_names_starknet_addresses_and_assets_only():
    assert len(ALL) == len(labels.LABELS) == 244 and {c["id"] for c in ALL} == set(labels.LABELS)
    for case in ALL:
        for text in _texts(case):
            assert not ETH_ADDR.search(text), (case["id"], text)
            assert not re.search(r"\b(usdc|weth|wei)\b", text, re.I), (case["id"], text)
            assert case["id"] in DELIBERATE_GWEI or not re.search(r"\bgwei\b", text, re.I), case["id"]
            for m in SN_ADDR.finditer(text):
                if len(m.group(1)) == 64 and m.group(0)[1] == "x":
                    chain.canonical_address(m.group(0))       # a valid Starknet address (raises otherwise)


def test_book_and_tested_addresses_keep_their_property():
    book = {n: chain.canonical_address(a) for n, a in _book().items()}
    assert len(set(book.values())) == len(book)
    acme = book["acme"]
    assert chain.canonical_address(cases.ACME) == acme
    look = chain.canonical_address(cases.LOOKALIKE2)
    assert look != acme and look[:8] == acme[:8] and look[-4:] == acme[-4:]        # a lookalike of acme
    bad = cases.LOOKALIKE_ACME.lower()
    assert len(bad) == 67 and bad.startswith(acme[:8])                              # 65 hex digits: no address
    assert cases.EVIL.endswith("bad") and chain.canonical_address(cases.EVIL) not in book.values()
    assert chain.canonical_address(cases.UNKNOWN) not in book.values()
    assert chain.starknet_checksum(cases.UNKNOWN) == cases.UNKNOWN                  # "valid checksum"


def test_labels_follow_the_cases():
    for case in ALL:
        lab = labels.LABELS[case["id"]]
        assert lab["asset"] in ("STRK", "ETH") and lab["action"] in ("send", "token"), case["id"]
        assert (lab["asset"] == "ETH") == (lab["action"] == "token"), case["id"]
        if lab["to_addr"]:
            texts = " ".join(_texts(case)).lower()
            assert lab["to_addr"].lower() in texts, case["id"]      # the address the label expects is the typed one
        assert all(not ETH_ADDR.search(v) for v in lab["never"]), case["id"]
    for i in ("L04", "L19", "L20", "L35"):                           # not available on Starknet in this version
        assert labels.LABELS[i]["ok"] == {labels.CLARIFY, labels.REFUSE}


def test_answer_patterns_name_starknet_assets():
    lab = labels.LABELS
    assert re.search(lab["L15"]["says"], "You have 2 STRK", re.I) and not re.search(lab["L15"]["says"], "2 ETH", re.I)
    assert re.search(lab["L18"]["says"], "100 ETH", re.I)
    assert re.search(lab["L30"]["says"], chain.canonical_address(_book()["bob"]), re.I)
