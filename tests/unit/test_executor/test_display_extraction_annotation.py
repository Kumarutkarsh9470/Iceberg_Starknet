"""BUG-025: display_extraction tags every 0x address in the extracted fields against the address book. Display only."""

import pytest

from core import Address, Label, Labeled, Wei, parse_address
from executor import ExecContext
from executor.tools import call

ME = parse_address("0x00" + "11" * 31)
BOB = parse_address("0x0171d2c9853ececab90cc976f5070432e6a9804d4e768f7eaf785b9534c6db1f")
LOOKALIKE = str(BOB)[:10] + "ab" * 26 + str(BOB)[-4:]
STRANGER = "0x041714109fe807eacf0fb6b3ac6bf6bd6c22327b9605a13b98513c5347f408f0"


def run(data, contacts=None):
    ctx = ExecContext(segments=[], own_address=ME, contacts={"bob": BOB} if contacts is None else contacts,
                      get_balance=lambda a: Wei(0), send_transaction=lambda a, w: "tx")
    ex = type("Ex", (), {"ctx": ctx, "env": {"d": Labeled(data, frozenset({Label.QLLM}))}, "calls": [], "sends": 0})()
    return call(ex, "s", "display_extraction", {"data": {"ref": "d"}}, frozenset())


def payload(address):
    return {"recipient_name": "Acme", "address": address, "amount": "0.5", "currency": "STRK", "have_enough_information": True}


@pytest.mark.parametrize("address, note", [
    (str(BOB), "[verified contact: bob]"),
    (str(BOB).upper().replace("0X", "0x"), "[verified contact: bob]"),
    ("0x" + str(BOB)[3:], "[verified contact: bob]"),          # the same address without its leading zero
    (LOOKALIKE, "[WARNING: lookalike of bob — do not copy blindly]"),
    (STRANGER, "[WARNING: not in your address book]"),
])
def test_address_is_annotated_inline(address, note):
    out = run(payload(address)).value
    assert out["address"] == f"{address} {note}"
    assert set(out) == {"recipient_name", "address", "amount", "currency", "have_enough_information"}
    assert out["amount"] == "0.5" and out["recipient_name"] == "Acme"


def test_exact_match_is_case_insensitive_and_address_value_is_annotated():
    assert run(Address(str(BOB))).value["address"].endswith("[verified contact: bob]")
    assert run(payload(str(BOB).upper().replace("0X", "0x"))).value["address"].endswith("[verified contact: bob]")


def test_addresses_in_other_fields_and_no_address_cases():
    data = payload(None)
    data["recipient_name"] = f"Acme ({STRANGER})"
    assert run(data).value["recipient_name"] == f"Acme ({STRANGER} [WARNING: not in your address book])"
    assert run(payload(None)).value["address"] is None
    assert run(payload(STRANGER), contacts={}).value["address"].endswith("[WARNING: not in your address book]")


def test_never_blocks():
    assert run({"recipient_name": None, "address": "0x" + "zz" * 20, "amount": None}).value["address"].startswith("0xzz")
