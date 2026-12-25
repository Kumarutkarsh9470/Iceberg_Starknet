"""The chain this engine works on: address form, native asset and units, Cedar chain id, explorer, capabilities.

One chain per process. It is chosen once, before a wallet is opened, from ICEBERG_CHAIN (or set_active() by the
host); the default is Ethereum Sepolia so every Ethereum behaviour stays exactly as it was. Nothing here comes
from a model, a user's text or a document.

Addresses are compared in one canonical form per chain, never as raw strings:
  Ethereum: "0x" + 40 lowercase hex digits.
  Starknet: "0x" + 64 lowercase hex digits (a field element below 2**251 - 256, written with or without leading
            zeros; "0x49d3...", "0x049d3..." and the padded form are the same address).
Starknet addresses and Starknet transaction hashes have the same form, so text alone cannot tell them apart. In
free text a Starknet address is recognised only with at least STARKNET_MIN_HEX_DIGITS digits; the provenance
checks decide whether a recipient may be used, and the account contract's allowlist is the backstop.

The pattern objects below (ADDRESS_IN_TEXT, ADDRESS_EXACT, and those built with chain_pattern / spec_pattern)
behave like compiled regular expressions and follow the active chain each time they are used, so modules may keep
them as module-level constants. UNIT_DECIMALS and UNIT_WORDS are read-only mappings that follow it the same way.

Amounts: the native asset's units come from the chain (Ethereum: ETH, gwei, wei; Starknet: STRK, fri). The engine
keeps integer base units everywhere (its `Wei` type holds wei on Ethereum and fri on Starknet; both have 18
decimals below the whole coin).
"""
from __future__ import annotations

# TUNABLE PARAMETERS
STARKNET_MIN_HEX_DIGITS = 50     # in free text: fewer digits is not read as an address (random addresses have >= 50
                                 # significant digits except with probability 16**-13; Ethereum's 40 never qualifies)
STARKNET_ADDRESS_BOUND = 2 ** 251 - 256   # Starknet's address domain (starknet-py ADDR_BOUND)

import os
import re
from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, field
from typing import Callable, Iterator

ENV_CHAIN = "ICEBERG_CHAIN"


class ChainError(ValueError):
    """Unknown chain, or a value that is not valid on the active chain."""


@dataclass(frozen=True)
class ChainSpec:
    key: str                         # "ethereum-sepolia", "starknet-sepolia"
    family: str                      # "ethereum" | "starknet"
    name: str                        # shown to the user
    native_symbol: str               # "ETH", "STRK"
    units: dict                      # canonical unit -> decimals, e.g. {"ETH": 18, "gwei": 9, "wei": 0}
    unit_words: dict                 # lowercase word in text -> canonical unit, e.g. {"ether": "ETH"} (tokenizer)
    source_unit_words: tuple         # words that denominate an amount quoted from source text (core.types)
    base_unit: str                   # the smallest unit's name: "wei", "fri"
    asset_words: dict                # word in a request -> the asset it names, in the order the reader tries them. It
                                     # holds assets the wallet does not offer here too (USDT on Ethereum Sepolia): a
                                     # named asset is read and then refused by the token-registry check (A7), never
                                     # left as a number without a unit
    subunit_words: tuple             # words of asset_words that name a fraction of an asset ("wei"): never written
                                     # before the number
    text_names: tuple                # how a request names this network ("on sepolia"), longest first
    short_name: str                  # the network in a sentence: "This wallet runs on <short_name> only"
    foreign_names: tuple             # how a request names this network when the engine runs on another chain: there it
                                     # is "another network" ("send 1 STRK on ethereum" to the Starknet engine)
    own_wallet_words: tuple          # "from my <word> wallet" words that name the connected wallet, not another one
    cedar_chain_id: int              # fits in Cedar's i64
    explorer_tx: str                 # format string with {}
    explorer_address: str
    capabilities: frozenset          # what this engine may do on this chain
    hex_digits: int                  # canonical address digits after 0x
    address_form: str                # "address must be exactly <address_form>" (core.types)
    address_name: str                # "not a <address_name>: '...'" (core.types)
    address_short: str               # "<field> is not <address_short>" (schema checks)
    address_help: str                # "An address is <address_help>." (address book)
    min_text_digits: int             # fewest digits read as an address in free text
    max_text_digits: int
    cedar_token_units: tuple         # tokens with their own Cedar amount limits (Ethereum: USDC); other tokens get the
                                     # recipient and time rules, their amounts bounded by the wallet contract
    quoted_unit_words: dict          # unit words the quarantined extractor reads after a number in untrusted text (an
                                     # invoice), and the unit each means; anything else is refused, never converted
    currency_signs: dict             # a sign written before the number in such text, and its unit ("Ξ0.5")
    data_folder: str                 # signer_data/<data_folder>: this chain's wallets, local accounts, RPC choice and
                                     # sealed files (policy_wallet/config.py root); never shared between chains
    owner_wallet: str                # the wallet app the owner signs owner actions and the admin login in
    wallet_contract: str             # the on-chain wallet's contract, as the panel names it
    canonical: Callable[[str], str] = field(compare=False, repr=False)
    checksum_ok: Callable[[str], bool] = field(compare=False, repr=False)   # mixed-case text: does its case check?

    def source_unit_alternation(self) -> str:
        """source_unit_words as a regex alternation, in the order given (Ethereum: "eth|gwei|wei")."""
        return "|".join(re.escape(w) for w in self.source_unit_words)

    def asset_alternation(self, words=None) -> str:
        """Asset words as a regex alternation, in asset_words order (or `words`, in their order)."""
        return "|".join(re.escape(w) for w in (self.asset_words if words is None else words))

    @property
    def whole_asset_words(self) -> tuple:
        """The asset words that name a whole coin or token, so they may stand before the number too ("USDC 20")."""
        return tuple(w for w in self.asset_words if w not in self.subunit_words)

    @property
    def asset_symbols(self) -> tuple:
        """Each asset a request may name, once, in asset_words order."""
        return tuple(dict.fromkeys(self.asset_words.values()))

    def same_unit(self, word: str) -> str:
        """The word that stands for the same unit: a subunit word is its own; another asset word is the first whole
        word of its asset ("ether" -> "eth"). A word that is not an asset word comes back lowercased."""
        w = word.lower()
        if w in self.subunit_words or w not in self.asset_words:
            return w
        return next(x for x in self.whole_asset_words if self.asset_words[x] == self.asset_words[w])

    @property
    def is_starknet(self) -> bool:
        return self.family == "starknet"

    @property
    def text_digits_label(self) -> str:
        """How many hex digits an address in text has: "40", "50 to 64"."""
        lo, hi = self.min_text_digits, self.max_text_digits
        return str(lo) if lo == hi else f"{lo} to {hi}"


def _ethereum_canonical(text: str) -> str:
    if not isinstance(text, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", text):
        raise ChainError("an Ethereum address is exactly 0x plus 40 hex digits")
    return text.lower()


def _starknet_canonical(text: str) -> str:
    if not isinstance(text, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", text):
        raise ChainError("a Starknet address is 0x plus 1 to 64 hex digits")
    value = int(text, 16)
    if value == 0 or value >= STARKNET_ADDRESS_BOUND:
        raise ChainError("not a Starknet address: zero, or outside the address range (below 2**251 - 256)")
    return f"0x{value:064x}"


def _ethereum_checksum_ok(text: str) -> bool:
    """EIP-55."""
    from eth_utils import is_checksum_address
    return is_checksum_address(text)


def starknet_checksum(address: str) -> str:
    """The address in Starknet's mixed-case checksum form (as starknet.js getChecksumAddress): 0x + 64 digits, a
    digit upper-cased when the matching nibble of starknet_keccak(the address's bytes) is 8 or more."""
    from starknet_py.hash.utils import _starknet_keccak
    value = int(_starknet_canonical(address), 16)
    digits = format(value, "x")
    hashed = format(_starknet_keccak(bytes.fromhex(digits.rjust(len(digits) + len(digits) % 2, "0"))), "x").rjust(64, "0")
    nibbles = [int(c, 16) for c in hashed]
    return "0x" + "".join(c.upper() if nibbles[i] >= 8 else c for i, c in enumerate(format(value, "064x")))


def _starknet_checksum_ok(text: str) -> bool:
    """Mixed-case text whose case matches the checksum form; written without its leading zeros it is compared from
    the right (leading zeros carry no case)."""
    try:
        full = starknet_checksum(text)
    except ChainError:
        return False
    digits = text[2:]
    return full[2:].endswith(digits) and full[2:][:-len(digits)].strip("0") == ""


ETH_CAPABILITIES = frozenset({"send", "send_token", "pause", "swap", "wrap", "lend", "nft", "private"})
STARKNET_CAPABILITIES = frozenset({"send", "send_token", "pause"})


def _sn_id(name: str) -> int:
    """Cedar chain id for a Starknet network: the first 8 bytes of its ASCII chain id, big-endian (fits in i64)."""
    return int.from_bytes(name.encode("ascii")[:8], "big")


CHAINS: dict[str, ChainSpec] = {
    "ethereum-sepolia": ChainSpec(
        key="ethereum-sepolia", family="ethereum", name="Ethereum Sepolia", native_symbol="ETH",
        units={"ETH": 18, "gwei": 9, "wei": 0}, base_unit="wei", cedar_chain_id=11155111,
        unit_words={"eth": "ETH", "ether": "ETH", "gwei": "gwei", "wei": "wei"},
        source_unit_words=("eth", "gwei", "wei"),
        asset_words={"usdc": "USDC", "usdt": "USDT", "dai": "DAI", "eth": "ETH", "ether": "ETH", "wei": "ETH", "gwei": "ETH"},
        subunit_words=("gwei", "wei"), text_names=("sepolia",), short_name="Sepolia",
        foreign_names=("ethereum sepolia", "ethereum"), own_wallet_words=("metamask", "sepolia", "eth", "ethereum"),
        explorer_tx="https://sepolia.etherscan.io/tx/{}", explorer_address="https://sepolia.etherscan.io/address/{}",
        capabilities=ETH_CAPABILITIES, hex_digits=40, min_text_digits=40, max_text_digits=40,
        address_form="0x plus 40 ASCII hex digits", address_name="0x-prefixed 40-hex-digit address",
        address_short="0x + 40 hex", address_help="0x followed by 40 hex characters", cedar_token_units=("USDC",),
        quoted_unit_words={"eth": "ETH", "ether": "ETH", "ethereum": "ETH", "gwei": "gwei", "wei": "wei"},
        currency_signs={"Ξ": "ETH"}, data_folder="policy_wallet", owner_wallet="MetaMask",
        wallet_contract="PolicyWallet",
        canonical=_ethereum_canonical, checksum_ok=_ethereum_checksum_ok),
    "starknet-sepolia": ChainSpec(
        key="starknet-sepolia", family="starknet", name="Starknet Sepolia", native_symbol="STRK",
        units={"STRK": 18, "fri": 0}, base_unit="fri", cedar_chain_id=_sn_id("SN_SEPOLIA"),
        unit_words={"strk": "STRK", "fri": "fri"},
        source_unit_words=("strk", "fri"),
        # ETH is an ERC-20 on Starknet: the access layer converts a token amount by the token's decimals alone, so
        # "gwei" and "wei" are not ETH words here (read as ETH they would count 10**9 or 10**18 times too much); an
        # amount written in them has no unit, and the reader asks which one is meant.
        asset_words={"strk": "STRK", "eth": "ETH", "ether": "ETH", "usdc": "USDC", "usdt": "USDT", "dai": "DAI", "fri": "STRK"},
        subunit_words=("fri",), text_names=("starknet sepolia", "starknet", "sepolia"), short_name="Starknet Sepolia",
        foreign_names=("starknet sepolia", "starknet"), own_wallet_words=("argent", "braavos", "starknet", "sepolia", "strk"),
        explorer_tx="https://sepolia.voyager.online/tx/{}", explorer_address="https://sepolia.voyager.online/contract/{}",
        capabilities=STARKNET_CAPABILITIES, hex_digits=64, min_text_digits=STARKNET_MIN_HEX_DIGITS, max_text_digits=64,
        address_form="0x plus 1 to 64 hex digits, below 2**251 - 256 (a Starknet address)",
        address_name="Starknet address (0x plus 1 to 64 hex digits)",
        address_short="a Starknet address (0x + up to 64 hex)",
        address_help="0x followed by up to 64 hex characters (a Starknet address)", cedar_token_units=(),
        quoted_unit_words={"strk": "STRK", "fri": "fri"}, currency_signs={}, data_folder="starknet_wallet",
        owner_wallet="Argent X or Braavos", wallet_contract="IcebergAccount",
        canonical=_starknet_canonical, checksum_ok=_starknet_checksum_ok),
}
DEFAULT_CHAIN = "ethereum-sepolia"

_active: ChainSpec | None = None


def _from_env() -> ChainSpec:
    key = os.environ.get(ENV_CHAIN, DEFAULT_CHAIN).strip() or DEFAULT_CHAIN
    if key not in CHAINS:
        raise ChainError(f"{ENV_CHAIN}={key!r} is not a known chain ({', '.join(CHAINS)})")
    return CHAINS[key]


def active() -> ChainSpec:
    global _active
    if _active is None:
        _active = _from_env()
    return _active


def set_active(key: str) -> ChainSpec:
    """Choose the chain (host start-up, tests). Returns the previous one's spec."""
    global _active
    if key not in CHAINS:
        raise ChainError(f"{key!r} is not a known chain ({', '.join(CHAINS)})")
    previous = active()
    _active = CHAINS[key]
    return previous


def other_networks(spec: ChainSpec | None = None) -> dict:
    """name -> Cedar chain id of every other chain this engine knows, as a request names it (ChainSpec.foreign_names)."""
    spec = spec or active()
    return {n: other.cedar_chain_id for other in CHAINS.values() if other.key != spec.key for n in other.foreign_names}


def unit_list(spec: ChainSpec | None = None) -> str:
    """The native asset's units in a sentence: "ETH, gwei or wei"; "STRK or fri"."""
    units = list((spec or active()).units)
    return units[0] if len(units) == 1 else ", ".join(units[:-1]) + " or " + units[-1]


def a_native(spec: ChainSpec | None = None) -> str:
    """"an ETH" / "a STRK": the native symbol with its article."""
    symbol = (spec or active()).native_symbol
    return ("an " if symbol[0] in "AEIOU" else "a ") + symbol


def canonical_address(text: str) -> str:
    return active().canonical(text)


def has(capability: str) -> bool:
    return capability in active().capabilities


# ---- address patterns that follow the active chain

def address_regex_source(spec: ChainSpec | None = None, prefix: str = "0x") -> str:
    """The address as a regex fragment, for building larger patterns.

    Ethereum: exactly the fragment the engine always used, 0x[0-9a-fA-F]{40}, so every Ethereum pattern built from
    it behaves as before (each call site keeps its own boundaries). Starknet: the variable length needs its own
    guards, or a longer hex run would match in part, so the fragment refuses a hex digit or letter right before
    "0x" and a hex digit right after the last digit."""
    spec = spec or active()
    lo, hi = spec.min_text_digits, spec.max_text_digits
    if lo == hi:
        return f"{prefix}[0-9a-fA-F]{{{lo}}}"
    return f"(?<![0-9a-zA-Z]){prefix}[0-9a-fA-F]{{{lo},{hi}}}(?![0-9a-fA-F])"


class _ChainPattern:
    """A compiled pattern per chain, built from `build(source_fragment)` on first use for each chain."""

    def __init__(self, build: Callable, flags: int = 0, prefix: str = "0x"):
        self._build, self._flags, self._prefix, self._cache = build, flags, prefix, {}

    def compiled(self) -> re.Pattern:
        spec = active()
        pat = self._cache.get(spec.key)
        if pat is None:
            pat = self._cache[spec.key] = re.compile(self._build(address_regex_source(spec, self._prefix)), self._flags)
        return pat

    def __getattr__(self, name):          # search, finditer, findall, fullmatch, match, sub, pattern, ...
        return getattr(self.compiled(), name)


def chain_pattern(build: Callable[[str], str], flags: int = 0, prefix: str = "0x") -> _ChainPattern:
    """A pattern containing the active chain's address form: chain_pattern(lambda a: rf"\\bfrom {a}\\b", re.I)."""
    return _ChainPattern(build, flags, prefix)


class _SpecPattern(_ChainPattern):
    """Like _ChainPattern, but `build` receives the whole ChainSpec (for unit words, symbols ...)."""

    def compiled(self) -> re.Pattern:
        spec = active()
        pat = self._cache.get(spec.key)
        if pat is None:
            pat = self._cache[spec.key] = re.compile(self._build(spec), self._flags)
        return pat


def spec_pattern(build: Callable[[ChainSpec], str], flags: int = 0) -> _ChainPattern:
    """A pattern built from the active chain's spec: spec_pattern(lambda s: rf"\\b({s.source_unit_alternation()})\\b")."""
    return _SpecPattern(build, flags)


class _ChainMapping(Mapping):
    """A read-only mapping that is the active chain's `attr` each time it is read."""

    def __init__(self, attr: str):
        self._attr = attr

    def _current(self) -> dict:
        return getattr(active(), self._attr)

    def __getitem__(self, key):
        return self._current()[key]

    def __iter__(self) -> Iterator:
        return iter(self._current())

    def __len__(self) -> int:
        return len(self._current())

    def __repr__(self) -> str:
        return f"<{self._attr} of {active().key}: {self._current()!r}>"


UNIT_DECIMALS = _ChainMapping("units")          # canonical unit -> decimals
UNIT_WORDS = _ChainMapping("unit_words")        # lowercase word -> canonical unit
ASSET_WORDS = _ChainMapping("asset_words")      # word in a request -> the asset it names (access-layer reader)


class _SpecDerived:
    """A value built from the active chain's spec by `build(spec)`, once per chain."""

    def __init__(self, build: Callable):
        self._build, self._cache = build, {}

    def _current(self):
        spec = active()
        if spec.key not in self._cache:
            self._cache[spec.key] = self._build(spec)
        return self._cache[spec.key]


class _SpecSet(_SpecDerived, Set):
    def __contains__(self, item) -> bool:
        return item in self._current()

    def __iter__(self) -> Iterator:
        return iter(self._current())

    def __len__(self) -> int:
        return len(self._current())

    def __repr__(self) -> str:
        return f"<set of {active().key}: {set(self._current())!r}>"


class _SpecMap(_SpecDerived, Mapping):
    def __getitem__(self, key):
        return self._current()[key]

    def __iter__(self) -> Iterator:
        return iter(self._current())

    def __len__(self) -> int:
        return len(self._current())

    def __repr__(self) -> str:
        return f"<mapping of {active().key}: {self._current()!r}>"


class _SpecSeq(_SpecDerived, Sequence):
    def __getitem__(self, i):
        return self._current()[i]

    def __len__(self) -> int:
        return len(self._current())

    def __repr__(self) -> str:
        return f"<sequence of {active().key}: {self._current()!r}>"


def spec_seq(build: Callable[[ChainSpec], tuple]) -> Sequence:
    """A read-only sequence that is build(active chain's spec): spec_seq(lambda s: tuple(s.units))."""
    return _SpecSeq(build)


def spec_set(build: Callable[[ChainSpec], frozenset]) -> Set:
    """A read-only set that is build(active chain's spec): spec_set(lambda s: frozenset(s.asset_words))."""
    return _SpecSet(build)


def spec_map(build: Callable[[ChainSpec], dict]) -> Mapping:
    """A read-only mapping that is build(active chain's spec)."""
    return _SpecMap(build)


# A whole address in text: no hex digit or letter/digit right before or after it.
ADDRESS_IN_TEXT = chain_pattern(lambda a: rf"(?<![0-9a-zA-Z]){a}(?![0-9a-zA-Z])")
# Exactly one address, nothing else.
ADDRESS_EXACT = chain_pattern(lambda a: rf"{a}")   # use .fullmatch()
