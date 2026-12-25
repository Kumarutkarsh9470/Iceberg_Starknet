"""What the owner of an IcebergAccount signs (starknet_wallet/owner.py): no network, no key."""
import pytest

pytest.importorskip("starknet_py")

from starknet_py.hash.selector import get_selector_from_name  # noqa: E402

from starknet_wallet import owner  # noqa: E402
from starknet_wallet.owner import OwnerCallError, Setup, TokenSetup  # noqa: E402

OWNER = 0x064B48806902A367C8598F4F95C305E8C1A1ACBA5F082D294A43793113115691
OTHER = 0x078662E7352D062084B0010068B99288486C2D8B914F6E2A55CE945F8792C8B1
ACCOUNT = 0x0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDE
STRK = 0x04718F5A0FC34CC1AF16A1CDEE98FFB20C31F5CD61D6AB07201858F4287C938D
UNIT = 10 ** 18


def setup(**kw):
    base = dict(session_key=0x1234, session_expiry=2_000_000_000, recipients=(OTHER,),
                tokens=(TokenSetup(STRK, 5 * UNIT, 10 * UNIT),), fee_per_tx=UNIT, fee_daily=10 * UNIT)
    return Setup(**{**base, **kw})


def test_a_setup_follows_the_account_rules():
    setup()
    for bad, text in [
        (dict(session_key=0), "session key"),
        (dict(session_expiry=0), "expiry"),
        (dict(recipients=(OTHER, OTHER)), "once"),
        (dict(recipients=(0,)), "not a Starknet address"),
        (dict(recipients=(2 ** 251,)), "not a Starknet address"),
        (dict(tokens=(TokenSetup(STRK, 0, 0),)), "above 0"),
        (dict(tokens=(TokenSetup(STRK, 11 * UNIT, 10 * UNIT),)), "not above the daily"),
        (dict(tokens=(TokenSetup(STRK, UNIT, UNIT), TokenSetup(STRK, UNIT, UNIT))), "once"),
        (dict(fee_per_tx=0, fee_daily=0), "fee caps above 0"),
        (dict(fee_per_tx=2, fee_daily=1), "not above the daily"),
        (dict(fee_per_tx=1, fee_daily=2 ** 128), "out of range"),
        (dict(recipients=tuple(range(1, owner.MAX_SETUP_RECIPIENTS + 2))), "At most"),
    ]:
        with pytest.raises(OwnerCallError, match=text):
            setup(**bad)


def test_the_deployment_is_bound_to_the_owner_account():
    call, address = owner.deployment(OWNER, setup(), salt=7)
    again, same = owner.deployment(OWNER, setup(), salt=7)
    assert (call, address) == (again, same)
    form = call.wallet_form()
    assert form["entry_point"] == "deployContract"
    assert form["contract_address"] == "0x02ceed65a4bd731034c01113685c831b01c15d7d432f71afb1cf1634b53a2125"   # the UDC
    class_hash = owner.account_class()[0]
    assert call.calldata[:3] == (class_hash, 7, 1)          # class, salt, unique: the sender is mixed into the salt
    assert call.calldata[4] == OWNER                         # the constructor's first word
    # the same call from another account deploys elsewhere: the engine checks the computed address afterwards
    assert owner.deployment(OTHER, setup(), salt=7)[1] != address
    assert owner.deployment(OWNER, setup(fee_daily=11 * UNIT), salt=7)[1] != address


def test_owner_calls_and_their_calldata():
    assert owner.owner_call(ACCOUNT, "pause").calldata == ()
    assert owner.owner_call(ACCOUNT, "add_recipient", OTHER).calldata == (OTHER,)
    assert owner.owner_call(ACCOUNT, "set_token_limits", STRK, 5, 2 ** 130).calldata == (STRK, 5, 0, 0, 4)
    assert owner.owner_call(ACCOUNT, "lower_token_limits", STRK, 0, 0).calldata == (STRK, 0, 0, 0, 0)
    assert owner.owner_call(ACCOUNT, "set_guardian", 0).calldata == (0,)
    assert owner.owner_call(ACCOUNT, "set_session", 0x1234, 99).wallet_form() == {
        "contract_address": f"0x{ACCOUNT:064x}", "entry_point": "set_session", "calldata": ["0x1234", "0x63"]}
    for name, args, text in [("pause", (1,), "no arguments"), ("add_recipient", (0,), "not a Starknet address"),
                             ("set_token_limits", (STRK, 2, 1), "not above"), ("set_fee_limits", (1, 0), "not above"),
                             ("set_session", (0, 5), "needed"), ("transfer_ownership", (OTHER,), "Unknown"),
                             ("add_recipient", (), "Wrong arguments")]:
        with pytest.raises(OwnerCallError, match=text):
            owner.owner_call(ACCOUNT, name, *args)


def test_what_the_timelock_holds_back():
    assert not owner.power_adding(owner.owner_call(ACCOUNT, "pause"), 3600)
    assert not owner.power_adding(owner.owner_call(ACCOUNT, "lower_fee_limits", 1, 2), 3600)
    assert owner.power_adding(owner.owner_call(ACCOUNT, "add_recipient", OTHER), 3600)
    assert owner.power_adding(owner.owner_call(ACCOUNT, "unpause"), 3600)
    assert not owner.power_adding(owner.owner_call(ACCOUNT, "set_delay", 7200), 3600)    # longer: takes power away
    assert owner.power_adding(owner.owner_call(ACCOUNT, "set_delay", 60), 3600)         # shorter: adds power


def test_queue_and_execute_carry_the_same_call():
    inner = owner.owner_call(ACCOUNT, "add_recipient", OTHER)
    sel = get_selector_from_name("add_recipient")
    assert owner.queue(inner).calldata == (sel, 1, OTHER, 0)
    assert owner.queue(inner, slow=True).calldata[-1] == 1
    assert owner.execute_queued(3, inner).calldata == (3, sel, 1, OTHER)
    assert owner.cancel_queued(ACCOUNT, 3).calldata == (3,)
    from poseidon_py.poseidon_hash import poseidon_hash_many
    assert owner.call_hash(inner) == poseidon_hash_many([sel, 1, OTHER])


class _Views:
    """read_state's one batched request, answered from a table."""
    def __init__(self, answers):
        self.answers, self.asked, self.blocks = answers, [], []

    def views(self, *reads, block="latest"):
        self.asked.append(reads)
        self.blocks.append(block)
        return [self.answers[r[1]] for r in reads]


def test_read_state_decodes_one_batched_request():
    r = _Views({"get_owner": [OWNER], "get_guardian": [0], "get_session": [0x1234, 99], "is_paused": [1],
                "get_fee_limits": [5, 50], "get_fee_spent_today": [3], "get_delay": [0], "queued_count": [2],
                "get_token_limits": [1, 0, 0, 1], "get_token_spent_today": [7, 0], "is_allowed_recipient": [1]})
    s = owner.read_state(r, ACCOUNT, {"STRK": STRK}, (OTHER,))
    assert len(r.asked) == 1 and len(r.asked[0]) == 11
    assert s["owner"] == OWNER and s["paused"] and s["session_key"] == 0x1234 and s["session_expiry"] == 99
    assert s["tokens"]["STRK"] == {"per_tx": 1, "daily": 2 ** 128, "spent_today": 7}
    assert s["recipients"] == {OTHER: True} and (s["fee_per_tx"], s["fee_daily"]) == (5, 50)
    assert r.blocks == ["latest"]
    owner.read_state(r, ACCOUNT, {"STRK": STRK}, block={"block_number": 7})   # every read at the block named
    assert r.blocks[-1] == {"block_number": 7}


def test_an_owner_transfer_is_an_owner_call_to_the_tokens_transfer():
    c = owner.owner_transfer(ACCOUNT, STRK, OTHER, 2 ** 128 + 5)
    assert (c.to, c.entrypoint) == (ACCOUNT, "owner_call")
    assert c.calldata == (STRK, get_selector_from_name("transfer"), 3, OTHER, 5, 1)
    assert owner.power_adding(c, 60)                                       # timelocked, as the contract says
    for bad in (0, 2 ** 256, -1, True):
        with pytest.raises(owner.OwnerCallError):
            owner.owner_transfer(ACCOUNT, STRK, OTHER, bad)
    with pytest.raises(owner.OwnerCallError):
        owner.owner_transfer(ACCOUNT, STRK, 0, 1)
