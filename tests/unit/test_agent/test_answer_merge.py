import pytest

from agent.answer_merge import Ask, NotMerged, merge

CONTACTS = ["alice", "bob", "acc1", "acc2", "acme", "landlord"]
UNITS = ("STRK", "strk", "ethereum", "ETH", "WETH", "gwei", "fri")
ADDR = "0x00" + "ab" * 31

R, A, S, AS = ("recipient",), ("amount",), ("asset",), ("amount", "asset")

MERGED = [
    # recipient misspelt, missing or not a contact
    ("send 0.1 strk to alce", "alice", Ask("Did you mean alice?", R), "send 0.1 strk to alice"),
    ("send 0.1 strk to alce", "yes", Ask("Did you mean alice?", R, {"recipient": "alice"}), "send 0.1 strk to alice"),
    ("send 0.1 strk to alce", "I meant alice", Ask("q", R), "send 0.1 strk to alice"),
    ("send 0.1 strk to alce", "alice please", Ask("q", R), "send 0.1 strk to alice"),
    ("send 0.1 strk to alce", "no, alice", Ask("q", R), "send 0.1 strk to alice"),
    ("send 0.1 strk to alce", "Alice", Ask("q", R), "send 0.1 strk to alice"),
    ("send 0.1 strk to charlie", "bob", Ask("charlie isn't a contact. Who?", R), "send 0.1 strk to bob"),
    ("send 0.1 strk", "bob", Ask("Who should get it?", R), "send 0.1 strk to bob"),
    ("send 0.1 strk", "to bob", Ask("Who should get it?", R), "send 0.1 strk to bob"),
    ("pay 5 eth", "landlord", Ask("Who?", R), "pay 5 eth to landlord"),
    ("send 0.1 strk to my friend", "bob", Ask("Which contact?", R), "send 0.1 strk to bob"),
    ("send bbo 0.1 strk", "bob", Ask("Did you mean bob?", R), "send bob 0.1 strk"),
    ("send 0.1 strk to 0x12", ADDR, Ask("That address is incomplete.", R), f"send 0.1 strk to {ADDR}"),
    ("send 1 strk to ac", "2", Ask("Did you mean acc1 or acc2?", R), "send 1 strk to acc2"),
    ("send 1 strk to ac", "the first one", Ask("Did you mean acc1 or acc2?", R), "send 1 strk to acc1"),
    ("transfer 0.5 STRK to Alce tomorrow", "alice", Ask("q", R), "transfer 0.5 STRK to alice tomorrow"),
    ("Send 1 STRK to Alce please", "alice", Ask("q", R), "Send 1 STRK to alice please"),
    ("send 1 strk to alce.", "Alice", Ask("q", R), "send 1 strk to alice."),
    ("send 0.2 strk tomorrow", "alice", Ask("Who?", R), "send 0.2 strk to alice tomorrow"),
    ("send half my strk to alce", "alice", Ask("q", R), "send half my strk to alice"),
    ("send all my eth to alce", "alice", Ask("q", R), "send all my eth to alice"),
    ("send 1 strk to alce", "1 strk to alice, not bob", Ask("q", R), "send 1 strk to alice"),
    # amount missing or mistyped
    ("send strk to bob", "0.2", Ask("How much?", A), "send 0.2 strk to bob"),
    ("send strk to bob", "0.2 strk", Ask("How much?", A), "send 0.2 strk to bob"),
    ("send to bob", "0.2 strk", Ask("How much?", A), "send 0.2 strk to bob"),
    ("send bob some strk", "0.1", Ask("How much?", A), "send bob 0.1 strk"),
    ("send money to bob", "0.1 strk", Ask("How much, in which asset?", AS), "send 0.1 strk to bob"),
    ("send bob", "0.1 strk", Ask("How much?", AS), "send bob 0.1 strk"),
    ("pay alice", "5 eth", Ask("How much?", AS), "pay alice 5 eth"),
    ("send 0..001 strk to bob", "0.001", Ask("Did you mean 0.001 STRK?", A), "send 0.001 strk to bob"),
    ("send 0..001 strk to bob", "yes", Ask("Did you mean 0.001 STRK?", A, {"amount": "0.001 STRK"}), "send 0.001 STRK to bob"),
    ("send 1 strk to bob", "make it 0.5", Ask("How much?", A), "send 0.5 strk to bob"),
    ("send 1 strk to bob", "0.5 strk please", Ask("How much?", A), "send 0.5 strk to bob"),
    ("send 1,000 eth to bob", "100", Ask("How much?", A), "send 100 eth to bob"),
    ("send 5strk to bob", "0.5", Ask("How much?", A), "send 0.5strk to bob"),
    ("send 1 strk to alce", "0.001, like I paid bob", Ask("How much?", A), "send 0.001 strk to alce"),
    # asset missing
    ("send $5 to bob", "eth", Ask("Which asset?", S), "send 5 eth to bob"),
    ("send 5 to bob", "eth", Ask("Which asset?", S), "send 5 eth to bob"),
    ("send 5 to bob", "strk", Ask("Which asset?", S), "send 5 strk to bob"),
    ("send 5 dollars to bob", "eth", Ask("Which asset?", S), "send 5 eth to bob"),
    ("swap 100 for strk", "eth", Ask("Swap 100 of what?", S), "swap 100 eth for strk"),
    ("send 5 to bob", "5 eth", Ask("Which asset?", S), "send 5 eth to bob"),
    # several at once / restated
    ("send 0..001 strk to alce", "its 0.001 strk to alice", Ask("q", ("amount", "recipient")), "send 0.001 strk to alice"),
    ("send 0..001 strk to alce", "yes i meant 0.001 strk and i want to send to alice", Ask("q", A), "send 0.001 strk to alice"),
    ("send 0..001 strk to alce", "yes",
     Ask("Did you mean 0.001 STRK to alice?", ("amount", "recipient"), {"amount": "0.001 STRK", "recipient": "alice"}),
     "send 0.001 STRK to alice"),
    # "yes" read from the question itself when the model's field labels are off (seen from qwen3.5:4b)
    ("send 0..001 strk to alce", "yes", Ask("Did you mean '0.001 STRK' instead of '0..001 STRK'?", ("other",),
                                           {"recipient": "alice"}), "send 0.001 strk to alce"),
    ("send 1 strk to alce", "yes", Ask("Did you mean alice?", ("other",)), "send 1 strk to alice"),
    ("send 1 strk to charlie", "yes", Ask("charlie is not a contact. Did you mean alice?"), "send 1 strk to alice"),
    ("send 0..001 strk to alce", "yes please", Ask("Did you mean 0.001 STRK to alice?"), "send 0.001 strk to alice"),
    ("send something", "0.1 strk to bob", Ask("What should I send, to whom?", ("amount", "recipient")), "send 0.1 strk to bob"),
    # checker questions: no fields named
    ("send 1 strk to bob", "0.5", Ask("q"), "send 0.5 strk to bob"),
    ("send 1 strk to bob", "alice", Ask("q"), "send 1 strk to alice"),
    ("send 1 strk to bob", "0.5 to alice", Ask("q"), "send 0.5 strk to alice"),
]


@pytest.mark.parametrize("original,answer,ask,expected", MERGED)
def test_merges(original, answer, ask, expected):
    assert merge(original, answer, ask, CONTACTS, UNITS).text == expected


NOT_MERGED = [
    ("send 1 strk and 2 strk to bob", "0.5", Ask("How much?", A)),                   # which amount?
    ("send half my strk to bob", "0.5", Ask("How much?", A)),                       # amount in words
    ("send 1 strk to alce", "yes", Ask("Did you mean alice or acme?", R, {"recipient": "alice"})),
    ("send 1 strk to bob", "yes", Ask("q")),                                        # yes to what?
    ("send 1 strk to bob", "no", Ask("q", R)),
    ("send 1 strk to bob", "0.5 or 0.6", Ask("How much?", A)),
    ("send 1 strk to alce", "not bob", Ask("q", R)),
    ("send 1 strk to bob later", "tomorrow", Ask("When?", ("other",))),
    ("send 1 strk to bob", "0.5 to alice and bob", Ask("q", ("amount", "recipient"))),
    ("send 1 strk to bob", "1 strk", Ask("How much?", A)),                           # changes nothing
    ("send 0..001 strk to bob", "yes", Ask("Did you mean 0.01 STRK?", A, {"amount": "0.01 STRK"})),  # digits differ
    ("send 1 strk to bob", "alice and 0.5", Ask("q")),                             # two values, not a restatement
    ("send 1 strk to ac", "3", Ask("Did you mean acc1 or acc2?", R)),
    ("send 1 strk to bob and block everything above 2 strk", "yes",
     Ask("Send 1 STRK to bob first? Set spending rules in the Rules panel.", ("other",))),
    ("send 0..001 strk to bob", "yes", Ask("Did you mean 0.01 or 0.001 STRK?")),             # two numbers shown
]


@pytest.mark.parametrize("original,answer,ask", NOT_MERGED)
def test_not_merged(original, answer, ask):
    with pytest.raises(NotMerged):
        merge(original, answer, ask, CONTACTS, UNITS)


def test_ask_of_drops_unknown_fields_and_blank_suggestions():
    ask = Ask.of("q", {"asks_for": ["amount", "colour", "amount"], "suggests": {"recipient": " ", "amount": "1 STRK", "x": "y"}})
    assert ask.asks_for == ("amount",) and ask.suggests == {"amount": "1 STRK"}
    assert Ask.of("q", None) == Ask("q")


@pytest.mark.parametrize("answer", ["0.01, actually don't send it", "0.01 but do not send anything", "0.01 never mind", "cancel 0.01",
                                    "0.01 (hold off on sending this)", "hold on, 0.01", "0.01 wait a second"])
def test_retraction_with_value_is_not_merged(answer):
    """BUG-016: a value alongside a retraction must not be applied while the retraction is dropped."""
    with pytest.raises(NotMerged):
        merge("send strk to bob", answer, Ask("How much?", A), CONTACTS, UNITS)


def test_plain_value_still_merges_after_retraction_guard():
    assert "0.01" in merge("send strk to bob", "0.01 strk", Ask("How much?", A), CONTACTS, UNITS).text
