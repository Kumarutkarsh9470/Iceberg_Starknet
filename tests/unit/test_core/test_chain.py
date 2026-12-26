"""core.chain: the one chain this build serves (Starknet Sepolia): address form, units, patterns, networks it refuses."""
import re

import pytest

from core import chain


@pytest.fixture
def starknet():
    previous = chain.set_active("starknet-sepolia")
    yield chain.active()
    chain.set_active(previous.key)


STRK_TOKEN = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d"
ETH_ADDR = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"   # an Ethereum address (40 digits): not an address here


def test_the_only_chain_is_starknet_sepolia():
    assert list(chain.CHAINS) == ["starknet-sepolia"]
    assert chain.active().key == "starknet-sepolia"
    assert chain.active().cedar_chain_id == int.from_bytes(b"SN_SEPOL", "big")


@pytest.mark.parametrize("key", ["ethereum-sepolia", "starknet-mainnet"])
def test_unknown_chain_is_refused(key):
    with pytest.raises(chain.ChainError):
        chain.set_active(key)
    assert chain.active().key == "starknet-sepolia"


def test_ethereum_is_a_network_named_but_not_served():
    assert chain.other_networks() == {"ethereum sepolia": 11155111, "ethereum": 11155111}
    assert not set(chain.other_networks().values()) & {s.cedar_chain_id for s in chain.CHAINS.values()}


def test_unknown_chain_in_the_environment_is_refused(monkeypatch):
    monkeypatch.setenv(chain.ENV_CHAIN, "bitcoin")
    with pytest.raises(chain.ChainError):
        chain._from_env()


def test_an_ethereum_address_is_not_a_starknet_address_in_text(starknet):
    assert chain.ADDRESS_IN_TEXT.findall(f"pay {ETH_ADDR}") == []


def test_starknet_canonical_pads_to_64_digits(starknet):
    short = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d"
    assert chain.canonical_address(short) == STRK_TOKEN
    assert chain.canonical_address(STRK_TOKEN.upper().replace("0X", "0x")) == STRK_TOKEN
    assert chain.canonical_address("0x1") == "0x" + "0" * 63 + "1"


@pytest.mark.parametrize("bad", ["0x0", "0x" + "0" * 64, hex(chain.STARKNET_ADDRESS_BOUND), "0x" + "f" * 64,
                                 "0x" + "1" * 65, "0x", "4718f5a0", "0xZZ", 5])
def test_starknet_canonical_refuses_outside_the_address_range(starknet, bad):
    with pytest.raises(chain.ChainError):
        chain.canonical_address(bad)


def test_starknet_largest_address_is_accepted(starknet):
    top = hex(chain.STARKNET_ADDRESS_BOUND - 1)
    assert int(chain.canonical_address(top), 16) == chain.STARKNET_ADDRESS_BOUND - 1


def test_address_fragment_has_variable_length_guards(starknet):
    n = chain.STARKNET_MIN_HEX_DIGITS
    assert chain.address_regex_source() == f"(?<![0-9a-zA-Z])0x[0-9a-fA-F]{{{n},64}}(?![0-9a-fA-F])"


def test_address_in_text_finds_starknet_addresses_only(starknet):
    text = f"pay {STRK_TOKEN} and {ETH_ADDR}"
    assert chain.ADDRESS_IN_TEXT.findall(text) == [STRK_TOKEN]


def test_starknet_address_in_text_needs_enough_digits(starknet):
    n = chain.STARKNET_MIN_HEX_DIGITS
    assert chain.ADDRESS_IN_TEXT.findall("x 0x" + "a" * n + " y") == ["0x" + "a" * n]
    assert chain.ADDRESS_IN_TEXT.findall("x 0x" + "a" * (n - 1) + " y") == []


def test_starknet_address_in_text_is_never_part_of_a_longer_run(starknet):
    assert chain.ADDRESS_IN_TEXT.findall("0x" + "a" * 65) == []        # too long: not cut to 64
    assert chain.ADDRESS_IN_TEXT.findall("a0x" + "a" * 60) == []       # glued to a word on the left
    assert chain.ADDRESS_IN_TEXT.findall("0x" + "a" * 60 + "g") == []  # glued to a word on the right


def test_chain_pattern_compiles_once_and_matches_whole_addresses(starknet):
    p = chain.chain_pattern(lambda a: rf"to ({a})", re.I)
    assert p.search(f"TO {STRK_TOKEN}").group(1) == STRK_TOKEN
    assert p.compiled() is p.compiled()
    assert p.search(f"to {STRK_TOKEN}0") is None           # 65 digits: not cut to 64


def test_units_are_strk_and_fri(starknet):
    assert dict(chain.UNIT_DECIMALS) == {"STRK": 18, "fri": 0}
    assert dict(chain.UNIT_WORDS) == {"strk": "STRK", "fri": "fri"}
    assert "gwei" not in chain.UNIT_WORDS and "wei" not in chain.UNIT_WORDS
    assert chain.unit_list() == "STRK or fri"


def test_capabilities(starknet):
    assert chain.has("send") and chain.has("send_token") and chain.has("pause")
    for missing in ("swap", "lend", "nft", "private"):
        assert not chain.has(missing)


def test_starknet_cedar_chain_id_is_the_ascii_prefix_of_sn_sepolia():
    spec = chain.CHAINS["starknet-sepolia"]
    assert spec.cedar_chain_id == 0x534E5F5345504F4C
    assert spec.cedar_chain_id < 2 ** 63


def test_starknet_checksum_matches_starknet_js():
    # starknet.js address tests: getChecksumAddress
    assert (chain.starknet_checksum("0x2fd23d9182193775423497fc0c472e156c57c69e4089a1967fb288a2d84e914")
            == "0x02Fd23d9182193775423497fc0c472E156C57C69E4089A1967fb288A2d84e914")


def test_mixed_case_must_carry_the_checksum(starknet):
    ok = chain.active().checksum_ok
    assert ok("0x02Fd23d9182193775423497fc0c472E156C57C69E4089A1967fb288A2d84e914")
    assert ok("0x2Fd23d9182193775423497fc0c472E156C57C69E4089A1967fb288A2d84e914")       # without the leading zero
    assert not ok("0x02fD23d9182193775423497fc0c472E156C57C69E4089A1967fb288A2d84e914")   # one letter's case changed
    assert not ok("0x02Fd23d9182193775423497fc0c472E156C57C69E4089A1967fb288A2d84e915")   # one digit changed
