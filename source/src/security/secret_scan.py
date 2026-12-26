# TUNABLE PARAMETERS
TIER = 5
MIN_MNEMONIC_WORDS = 12        # shortest BIP-39 phrase; a run this long is a seed unless it reads as a sentence (see below)
MNEMONIC_SIZES = (12, 15, 18, 21, 24)   # BIP-39 phrase lengths (the checksum is defined for these only)
MNEMONIC_BARE_RUN_WORDS = 16   # a run this long is a seed whatever it reads like (fixture prose, 6.9M chars: longest run is 9)
MNEMONIC_PARTIAL_WORDS = 10    # a run this long is a seed when seed wording is near or the words are delimiter-separated
# A 12..15 word run with no valid checksum, no seed wording and no delimiters is left alone when it holds one of these:
# list words that are grammar, so the run reads as a sentence ("list token symbol price ... trend then exit").
MNEMONIC_GRAMMAR_WORDS = frozenset({
    "again", "all", "almost", "already", "also", "any", "because", "before", "between", "can", "during", "either", "have",
    "into", "just", "more", "much", "must", "never", "now", "often", "once", "only", "other", "please", "same", "since",
    "still", "such", "that", "then", "there", "they", "this", "until", "very", "what", "when", "where", "will", "you"})
MNEMONIC_GAP_CHARS = 24        # most non-letter characters between two words of one run (numbering, quotes, indentation)
MNEMONIC_CONTEXT_CHARS = 64    # how far before / after a run seed wording counts
MNEMONIC_BRIDGE_CHARS = 48     # two runs this close are also tried as one phrase split by a sentence (checksum required)
MNEMONIC_STRUCTURED_SHARE = 0.8   # share of gaps that must be delimiters (not plain spaces / commas) for a "delimited" run
KEY_CONTEXT_CHARS = 48         # how far before a 0x-prefixed 64-hex token a single key word ("key", "pk", "secret") counts
KEY_FAR_CONTEXT_CHARS = 160    # how far before it an explicit phrase ("private key", "privkey", "secretKey") counts
URL_CONTEXT_CHARS = 300        # how far back the start of the URL around a 0x-prefixed token is looked for
FLAG_HEX64_IN_URL = True       # a 0x+64-hex in a URL is a key unless the URL names a hash (URL_HASH_LABELS); False: by wording only
HEX_GROUP_SIZES = (2, 4, 8, 16, 32)   # group sizes of a key written in pieces ("ac09 74be ..", "ac:09:..", two 32-hex lines)
HEX_SEP_CHARS = 6              # longest separator between two such groups
API_KEY_CONTEXT_CHARS = 40     # how far after an "api key" / "alchemy" / "infura" keyword its key may start
API_KEY_MIN_CHARS = 20         # shortest token read as a keyword-introduced API key (Alchemy keys / Infura ids are 32)
SK_KEY_MIN_CHARS = 20          # shortest body after "sk-" read as an OpenAI / OpenRouter / Anthropic-style key
PREFIX_KEY_MIN_CHARS = 30      # shortest body after "ghp_" / "github_pat_" / "AIza" read as a token
XPRV_MIN_CHARS = 60            # shortest base58 body after "xprv" read as an extended private key (a full one is 107)
REDACTION = "[REDACTED:{kind}]"
REDACT_MAX_PASSES = 6          # redact() rescans its own output until nothing is found; this only bounds a pathological input
MNEMONIC_NO_GRAMMAR_WORDS = 11   # a run this long, plain-spaced, with no grammar word is a seed (11 of 12 typed alone)
# Derived views (find() also scans the text as rewritten; every bound below keeps one call linear in the text):
DECODE_DEPTH = 2               # base64 / hex inside base64 / hex: how many layers are opened
DECODE_MIN_CHARS = 24          # shortest base64 / hex token that is decoded and scanned again
DECODE_MAX_CHARS = 4096        # longer tokens are not decoded (a run record's PDF stub, an image)
DECODE_MAX_TOKENS = 64         # most tokens decoded per text (per layer)
DECODE_PRINTABLE_SHARE = 0.9   # decoded bytes are scanned only when they read as text (this share printable)
VIEW_MIN_WORDS = 11            # the word views (rot13, reversed, fuzzy, other languages) run only on texts with this many words
DECIMAL_KEY_DIGITS = (70, 78)  # a plain integer of this many digits in [2^224, secp256k1 n) is a private key
DECIMAL_ID_LABELS = frozenset({"token", "tokenid", "id", "nft", "namehash", "labelhash", "node", "hash", "slot", "amount",
                               "wei", "value", "balance", "supply", "number", "field", "prime",
                               "modulus", "order"})   # the word before it names a number, not a key
OTHER_BIP39 = ("french", "spanish", "italian", "czech")   # eth_account's other Latin-script lists, accents folded
TYPO_MIN_LEN = 5               # a word this long one edit away from exactly one list word reads as that word (fuzzy view)
PREFIX_CHARS = 4               # a word of this length that starts exactly one list word reads as it (BIP-39 is 4-unique)
FILLER_MAX_CHARS = 2           # one short non-list word repeated between phrase words ("abandon x abandon x ...") is skipped
HALF_KEY_GAP_CHARS = 48        # two 32-hex halves this close, with key wording, are one private key
PASSWORD_MIN_CHARS = 6         # shortest value after "password is / password:" read as a password (needs a digit or symbol)
# One key word within KEY_CONTEXT_CHARS before a 0x token makes it a private key ...
KEY_WORDS = frozenset({"private", "priv", "secret", "signing", "pk", "sk", "privkey", "key", "seed",
                       "privatekey", "secretkey", "signingkey", "import", "wallet", "share", "confidential", "restore"})
# ... an explicit one counts within KEY_FAR_CONTEXT_CHARS: these, or a KEY_QUALIFIERS word directly followed by "key".
KEY_COMPOUNDS = frozenset({"privkey", "privatekey", "secretkey", "signingkey"})
KEY_QUALIFIERS = frozenset({"private", "priv", "secret", "signing"})
KEY_NEGATORS = frozenset({"public", "pub", "storage", "slot", "verification", "verifying", "viewing"})   # "<word> key" is no secret
# The word right before a 0x token names what it is; these name a hash / id, so key wording further back does not apply.
HASH_LABELS = frozenset({
    "tx", "txn", "txid", "txhash", "transaction", "transactions", "hash", "hashes", "blockhash", "block", "role", "topic",
    "topics", "slot", "root", "digest", "salt", "proof", "leaf", "namehash", "bytes", "sha", "keccak", "checksum",
    "commitment", "nullifier", "event", "log", "logs", "receipt", "uid", "calldata", "merkle", "pubkey", "public"})
LABEL_FILLERS = frozenset({"is", "was", "are", "of", "id", "no", "number", "with", "at"})   # skipped when reading that label
# On a chain whose addresses are written with 64 hex digits (Starknet: core.chain hex_digits), the same label can name an
# address: "my wallet address is 0x<64 hex>" is an address there, not a key, and so is a payment's destination ("send
# 5 STRK to 0x<64 hex>", "payee 0x.."). Only an explicit key phrase before it, or key wording after it, still flags it.
ADDRESS_LABELS = frozenset({"address", "addr", "account", "contract", "recipient", "payee", "to"})
# Any of these anywhere in a URL before the token (also any "...scan" host) marks the token as a hash / id.
URL_HASH_LABELS = HASH_LABELS | frozenset({
    "proposal", "proposals", "pool", "pools", "msg", "message", "messages", "attestation", "schema", "op", "userop",
    "order", "orders", "batch", "explorer", "blockscout", "tenderly", "snapshot", "search"})

"""Secret detection for ingress (tier 5) and for anything written to disk (runlog).

Kinds:
  private_key  - a bare 64-hex token;
               - a 0x-prefixed one with key wording before it ("pk: 0x..", "PRIVATE_KEY=0x..", {"privateKey": "0x.."};
                 identifiers are split at "_" and camelCase) or right after it ("0x.. is my private key"), or inside a URL
                 that does not name a hash. A 0x-prefixed 64-hex token alone is NOT flagged (the usual form of a
                 transaction hash / storage slot), nor is one whose own label names a hash ("the key transaction: 0x..",
                 "role 0x.. as the key admin") or, on Starknet, an address ("wallet address: 0x..", ADDRESS_LABELS);
               - 64 hex digits written in equal pieces ("ac09 74be ..", "ac:09:..", two 32-hex lines);
               - a WIF key (base58check verified), an xprv/yprv/zprv/tprv extended key, a PEM private-key block,
                 the base64 of 32 bytes after key wording;
               - a DECIMAL_KEY_DIGITS integer in [2^224, n) not labelled as a token id / amount;
               - two 32-hex halves close together with key wording ("key part 1: <32> key part 2: <32>").
  mnemonic     a run of BIP-39 English words (eth_account's local copy) separated by anything but letters (spaces,
               numbering, "|", "/", "_", quotes, bullets, emoji, NBSP, zero-width):
               - MNEMONIC_BARE_RUN_WORDS or more;
               - MIN_MNEMONIC_WORDS or more holding a checksum-valid phrase, or holding no grammar word
                 (MNEMONIC_GRAMMAR_WORDS: a 12-word sentence of list words is not a seed, 12 arbitrary list words are);
                 MNEMONIC_NO_GRAMMAR_WORDS already when only spaces / commas separate them (11 of 12 typed alone);
               - MNEMONIC_PARTIAL_WORDS or more with seed wording near, or delimiter-separated (11 of 12 words);
               - two close runs that join into a checksum-valid phrase (a phrase split by a sentence).
  api_key      "sk-..." keys, tokens with a fixed prefix (ghp_, github_pat_, AKIA, AIza, JWT, xox?-, glpat-), the value
               of a NAME_KEY / NAME_SECRET / NAME_TOKEN assignment, or a long letters+digits token shortly after an
               explicit keyword ("api key", "access token"). A provider name ("alchemy", "etherscan") or "bearer" only
               counts when the token is attached to it (same URL, "Bearer <token>", or a key/id/token word in between).
  keystore     a Web3 keystore JSON object ("ciphertext" plus "kdf"/"kdfparams"/"cipherparams"/"mac").
  password     the value after "password / passphrase / pwd" and "is", ":" or "=", when it holds a digit or a symbol.

Derived views. find() also scans bounded rewrites of the text and maps what it finds back to the original characters:
  - NFKC with zero-width characters removed (fullwidth digits, "aban<ZWSP>don"): every rule above;
  - rot13 and each word spelled backwards: the mnemonic rules;
  - fuzzy English: 4-letter prefixes, one-edit typos and one repeated filler word ("abandon x abandon x ...") read as
    list words; only a checksum-valid 12..24 word window counts;
  - the French, Spanish, Italian and Czech lists (accents folded): a run of MIN_MNEMONIC_WORDS list words;
  - base64 and hex tokens (DECODE_* bounds), decoded and scanned again up to DECODE_DEPTH layers (a phrase or a
    keystore file in base64); a token whose decoding holds a secret is that secret.

Still not covered: a 0x+64-hex token with no wording at all (a transaction hash looks the same), the base64 of a
32-byte key with no wording, encodings other than base64 / hex / rot13, other scripts (Japanese, Chinese, Korean
lists), a phrase with several typos per word, passwords given with no "password" wording.

If the BIP-39 list cannot be loaded, mnemonic detection cannot work: this is logged as an error, and run() (ingress)
rejects every input instead of letting seed phrases through. redact() keeps redacting the other kinds.

Detection only; never sends anything anywhere. Findings never echo the secret.
"""

import base64
import binascii
import hashlib
import logging
import re
import unicodedata
from bisect import bisect_left, bisect_right
from functools import cache

_log = logging.getLogger(__name__)

_INVISIBLE = "\u00a0\u200b\u200c\u200d\u2060\ufeff"   # NBSP and zero-width characters used as separators
_HEX64 = re.compile(r"(0[xX])?([0-9a-fA-F]{64})")
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")
_ALNUM_TOKEN = re.compile(r"[0-9A-Za-z]+")
_HEX_SEP = re.compile(r"[ \t%s]*(?:[:\-_.,|]|\r?\n)?[ \t%s]*" % (_INVISIBLE, _INVISIBLE))
_LIST_SEP = re.compile(r"""[\s,;|/&"'\[\]]{0,8}(?:(?:and|or)\s{1,3})?["']?""")   # between two 0x tokens of one list
# Identifier pieces: "PRIVATE_KEY" -> PRIVATE, KEY; "privateKey" -> private, Key; "DEPLOYER_PK" -> DEPLOYER, PK.
_SEGMENT = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
# Key wording right after a 0x token: "0x.. is my private key", "0x.. - my seed", "0x.. (signing key)". Anchored at the
# token so ordinary text further on ("tx 0x.., keep your private key safe") does not count.
_TRAILING_KEY = re.compile(
    r"(?i)[ \t\"'`)\]]*(?:[-\u2013\u2014:=,(|]+[ \t]*)?(?:(?:it|this|that|which)(?:'s[ \t]+|[ \t]+))?(?:(?:is|was|are|as)[ \t]+)?"
    r"(?:(?:my|the|your|our|his|her|their|a|an|this|that|wallet|account|argent|braavos|starknet|strk|old|new)[ \t]+)*"
    r"(?:private|priv|secret|signing|seed|privkey|pk|key)\b")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_VALUE = {c: i for i, c in enumerate(_B58)}
_WIF = re.compile(r"(?<![0-9A-Za-z])[5KL9c][%s]{50,51}(?![0-9A-Za-z])" % _B58)
_XPRV = re.compile(r"(?<![0-9A-Za-z])[xyztuvYZUV]prv[%s]{%d,}" % (_B58, XPRV_MIN_CHARS))
_PEM_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----")
_B64_KEY = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9_-]{43}=?)(?![A-Za-z0-9+/=_-])")
_WORD = re.compile(r"[A-Za-z]+")
_ASCII_ALNUM = re.compile(r"[0-9A-Za-z]")
_PLAIN_GAP = re.compile(r"[ \r\n]*[,;]?[ \r\n]*")   # how words follow each other in a sentence or a comma list
_SEED_WORDS = re.compile(
    r"(?i)seed|mnemonic|recover|restor|phrase|secret|bip[ -]?39|back[ -]?up|confidential"
    r"|(?<![a-z])(?:words?|import(?:ing|ed|s)?|(?:do not|don't|never) share)(?![a-z])")
_ZERO_WIDTH = frozenset("​‌‍⁠﻿­")
_MASK = "Ā"   # stands in for each character of a redaction marker in the word views: a letter that is no list word
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:0[xX])?[A-Za-z0-9+/_-]{%d,}={0,2}(?![A-Za-z0-9+/=_-])" % DECODE_MIN_CHARS)
_DECIMAL = re.compile(r"(?<![0-9.,])[0-9]{%d,%d}(?![0-9.,])" % DECIMAL_KEY_DIGITS)
_HEX32 = re.compile(r"(?<![0-9A-Za-z])(?:0[xX])?([0-9a-fA-F]{32})(?![0-9A-Za-z])")
_PASSWORD = re.compile(
    r"""(?i)(?<![a-z])(?:pass(?:word|phrase|wd|code)|pwd)s?["']?[ \t]{0,3}(?:(?:is|was|=>|[:=])[ \t]{0,3}){1,2}["'`]?"""
    r"""(?!\[REDACTED:)([^\s"'`]{%d,})""" % PASSWORD_MIN_CHARS)
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SK_KEY = re.compile(r"(?<![\w-])sk-[A-Za-z0-9_-]{%d,}" % SK_KEY_MIN_CHARS)
_PREFIX_KEY = re.compile(
    r"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{%(n)d,}|github_pat_[A-Za-z0-9_]{%(n)d,}|AIza[0-9A-Za-z_-]{%(n)d,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Za-z])"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|xox[abeoprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})"
    % {"n": PREFIX_KEY_MIN_CHARS})
# group 1: explicit credential wording; group 2: "bearer"; group 3: a provider name (see _api_keys).
_API_KEYWORD = re.compile(
    r"(?i)(?<!REDACTED:)(?<![A-Za-z0-9])(?:(api[ _-]?keys?|apikey|api[ _-]?token|access[ _-]?token|auth[ _-]?token)"
    r"|(bearer)|(alchemy|infura|quicknode|etherscan|openrouter|openai|anthropic))(?![A-Za-z0-9])")
_CREDENTIAL_WORD = re.compile(r"(?i)(?<![a-z])(?:keys?|tokens?|secret|id|credentials?)(?![a-z])")
# NAME_KEY=value, "apiSecret": "value", ACCESS_TOKEN: value ("token" only as part of a longer name: "token: X" names a coin).
_ASSIGN = re.compile(r"""(?i)(?:key|secret|(?<=[a-z0-9_.\-])token)s?["']?[ \t]{0,2}(?:=>|[:=])[ \t]{0,2}["'`]?""")
# A key-like token; a 0x-hex value (address, tx hash) is never read as an API key.
_API_TOKEN = re.compile(r"(?<![\w-])(?!0[xX][0-9a-fA-F]+(?![\w-]))[A-Za-z0-9_-]{%d,}(?![\w-])" % API_KEY_MIN_CHARS)
_KEYSTORE_FIELD = re.compile(r"""(?i)(["'])(ciphertext|cipherparams|kdfparams|kdf|mac)\1\s*:""")
_MARKER = "[REDACTED:"

Span = tuple[int, int, str]


@cache
def _bip39() -> frozenset[str]:
    try:
        from importlib.resources import files
        text = files("eth_account.hdaccount").joinpath("wordlist/english.txt").read_text(encoding="utf-8")
    except Exception:  # noqa: BLE001 - package layout changed
        _log.error("secret_scan: BIP-39 wordlist not found; seed phrases cannot be detected, ingress rejects all input")
        return frozenset()
    words = frozenset(w.strip() for w in text.split() if w.strip())
    if len(words) != 2048:
        _log.error("secret_scan: BIP-39 wordlist has %d words, not 2048; ingress rejects all input", len(words))
        return frozenset()
    return words


@cache
def _word_index(words: frozenset[str]) -> dict[str, int]:
    """word -> its 11-bit value. The English list is alphabetical, so the value is the rank."""
    return {w: i for i, w in enumerate(sorted(words))}


def find(text: str, _depth: int = 0) -> list[Span]:
    """(start, end, kind) for every secret-looking span, in order: the raw rules, then the derived views."""
    if not isinstance(text, str) or not text:
        return []
    out = _find_raw(text)
    extra = _derived(text, _depth)
    if not extra:
        return out
    spans = sorted(out)
    starts = [a for a, _, _ in spans]

    def inside(span: Span) -> bool:   # within a span the raw rules found already (raw spans may overlap: check all left)
        return any(a <= span[0] and span[1] <= b for a, b, _ in spans[:bisect_right(starts, span[0])])
    return sorted(out + [s for s in _merged(extra) if not inside(s)])


def _find_raw(text: str) -> list[Span]:
    mnemonics = _mnemonics(text)
    firm = _merged([(a, b, "private_key") for a, b in _encoded_keys(text)])   # WIF / xprv / PEM: win over api_key
    in_firm = _overlap_test(firm)
    api = [s for s in _api_keys(text) if not in_firm(s)]
    in_api = _overlap_test(api)
    hexes = [(a, b, "private_key") for a, b in _hex_keys(text, mnemonics) + _b64_keys(text)]
    out = [s for s in hexes if not in_api(s) and not in_firm(s)]   # "api key: <64 hex>" is an api_key
    out += firm + api + [(a, b, "private_key") for a, b in _split_hex_keys(text)]
    out += [(a, b, "mnemonic") for a, b in mnemonics]
    out += [(a, b, "private_key") for a, b in _decimal_keys(text) + _half_keys(text)]
    in_out = _overlap_test(_merged(out))
    out += [s for s in _passwords(text) if not in_out(s)]
    stores = _keystores(text)
    store_starts = [a for a, _, _ in stores]
    out = [s for s in out if not ((i := bisect_right(store_starts, s[0])) and s[1] <= stores[i - 1][1])] + stores
    return sorted(out)


def _merged(spans: list[Span]) -> list[Span]:
    """Sorted, with overlapping spans joined (the first one's kind)."""
    out: list[Span] = []
    for span in sorted(set(spans)):
        if not out or span[0] >= out[-1][1]:
            out.append(span)
        elif span[1] > out[-1][1]:
            out[-1] = (out[-1][0], span[1], out[-1][2])
    return out


def _overlap_test(others: list[Span]):
    """span -> whether it overlaps one of `others` (sorted and disjoint); a bisection, so find() stays linear."""
    starts = [a for a, _, _ in others]

    def overlaps(span: Span) -> bool:
        i = bisect_right(starts, span[0])
        return bool(i and others[i - 1][1] > span[0]) or (i < len(others) and others[i][0] < span[1])
    return overlaps


def _before(text: str, start: int, size: int) -> str:
    """The size characters before start, cut after the last redaction marker: replacing a secret by its marker shortens
    the text, and must not pull an earlier keyword into range (redact() has to be a fixed point)."""
    window = text[max(0, start - size):start]
    cut = window.rfind(_MARKER)
    if cut != -1:
        close = window.find("]", cut)
        window = window[close + 1:] if close != -1 else ""
    return window


def _after(text: str, end: int, size: int) -> str:
    window = text[end:end + size + len(_MARKER)]
    cut = window.find(_MARKER)
    return window[:size] if cut == -1 else window[:cut]


# ---------------------------------------------------------------- private keys

def _segments(window: str) -> list[tuple[str, int]]:
    return [(m.group().lower(), m.end()) for m in _SEGMENT.finditer(window)]


def _is_label(word: str, labels: frozenset[str]) -> bool:
    return word in labels or (word.endswith("s") and word[:-1] in labels) or (word.endswith("es") and word[:-2] in labels)


def _names_a_hash(segments: list[tuple[str, int]]) -> bool:
    """The token's own label ("tx 0x..", "hashes: 0x..", "hash is 0x..", "ROLE = 0x..") says it is a hash or an id."""
    label = next((s for s, _ in reversed(segments) if s not in LABEL_FILLERS), "")
    return _is_label(label, HASH_LABELS)


def _names_an_address(segments: list[tuple[str, int]]) -> bool:
    """The token's own label says it is an address ("wallet address: 0x..", "account 0x.."), on a chain whose addresses
    are 64 hex digits long. On a 40-digit chain a 64-digit token is never an address, so the label proves nothing."""
    from core import chain
    if chain.active().hex_digits != 64:
        return False
    label = next((s for s, _ in reversed(segments) if s not in LABEL_FILLERS), "")
    return _is_label(label, ADDRESS_LABELS)


def _paid_after(text: str, end: int) -> bool:
    """The token is followed by an amount in one of the active chain's assets ("0x.., 15 STRK please"): it is where a
    payment goes, on a chain whose addresses are 64 hex digits long. On a 40-digit chain it proves nothing."""
    from core import chain
    spec = chain.active()
    if spec.hex_digits != 64:
        return False
    return re.match(r"(?i)[ \t]*[,;:(\-\u2013\u2014]?[ \t]*(?:for[ \t]+|send[ \t]+|pay[ \t]+)?\d[\d,]*(?:\.\d+)?[ \t]*(?:"
                    + spec.asset_alternation() + r")\b", text[end:end + 80]) is not None


def _key_wording(segments: list[tuple[str, int]], size: int, explicit_only: bool = False) -> bool:
    """Key wording in a window of `size` characters that ends at the token: an explicit phrase anywhere in it, or a
    single key word in its last KEY_CONTEXT_CHARS (not with explicit_only)."""
    near = size if explicit_only else size - KEY_CONTEXT_CHARS
    for i, (seg, end) in enumerate(segments):
        previous = segments[i - 1][0] if i else ""
        if seg in KEY_COMPOUNDS or (seg in ("key", "keys") and previous in KEY_QUALIFIERS):
            return True
        if end > near and seg in KEY_WORDS and not (seg == "key" and previous in KEY_NEGATORS):
            return True
    return False


def _in_plain_url(text: str, start: int) -> bool:
    """The token sits in a URL whose earlier part does not name a hash (an explorer link does: /tx/, /block/, ...scan)."""
    chunk = _before(text, start, URL_CONTEXT_CHARS).split()[-1:] if start and not text[start - 1].isspace() else []
    if not chunk or "://" not in chunk[0]:
        return False
    return not any(_is_label(seg, URL_HASH_LABELS) or seg.endswith("scan") for seg, _ in _segments(chunk[0]))


def _hex_keys(text: str, mnemonics: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Whole 64-hex tokens: bare ones always; 0x-prefixed ones by their wording or URL. 0x tokens listed together
    ("private keys: 0x.., 0x..", "txs: 0x.., 0x.. and 0x..", "0x.., 0x.. are my keys") share one verdict."""
    out: list[tuple[int, int]] = []
    starts, ends = {a for a, _ in mnemonics}, {b for _, b in mnemonics}
    list_end, flagged, vetoed = -1, False, False   # the current list of 0x tokens
    waiting: list[tuple[int, int]] = []            # its members so far, while it is not flagged
    for m in _HEX64.finditer(text):
        a, b = m.start(), m.end()
        # a key glued to a mnemonic ("<64 hex>abandon abandon ...") has a letter next to it: the mnemonic's span is its boundary
        if a and _ASCII_ALNUM.match(text[a - 1]) and a not in ends:
            continue
        if b < len(text) and _ASCII_ALNUM.match(text[b]) and b not in starts:
            continue
        if m.group(1) is None:
            out.append((a, b))
            continue
        if not (list_end != -1 and a - list_end <= 16 and _LIST_SEP.fullmatch(text, list_end, a)):   # a new list
            window = _before(text, a, KEY_FAR_CONTEXT_CHARS)
            segments = _segments(window)
            vetoed = _names_a_hash(segments)
            if _names_an_address(segments) or _paid_after(text, b):   # only an explicit phrase ("private key for my account: 0x..") outweighs it
                flagged = not vetoed and _key_wording(segments, len(window), explicit_only=True)
            else:
                flagged = not vetoed and (_key_wording(segments, len(window))
                                          or (FLAG_HEX64_IN_URL and _in_plain_url(text, a)))
            waiting = []
        if not flagged and not vetoed and _TRAILING_KEY.match(text, b):
            flagged = True
            out += waiting
        list_end = b
        (out if flagged else waiting).append((a, b))
    return out


def _split_hex_keys(text: str) -> list[tuple[int, int]]:
    """Exactly 64 hex digits written as equal groups with the same separator between them (space, ":", "-", "_", ".",
    NBSP, zero-width; a line break may stand in for it). The run must be exactly 64 digits long and mix letters and
    digits: longer dumps, number tables, two UUIDs and two IPv6 addresses on one line do not qualify."""
    out: list[tuple[int, int]] = []
    start = first = end = count = size = 0   # first: where the digits begin (after an optional 0x)
    separator = ""

    def close() -> None:
        if count * size == 64 and count > 1:
            digits = "".join(_HEX_ONLY.findall(text[first:end]))
            if not digits.isdigit() and not digits.isalpha():
                out.append((start, end))

    for m in _ALNUM_TOKEN.finditer(text):
        a, b = m.span()
        prefixed = b - a > 2 and text[a] == "0" and text[a + 1] in "xX"
        body = a + 2 if prefixed else a
        hexy = b - body in HEX_GROUP_SIZES and _HEX_ONLY.fullmatch(text, body, b) is not None
        if (hexy and count and not prefixed and b - body == size and a - end <= HEX_SEP_CHARS
                and _HEX_SEP.fullmatch(text, end, a)):
            gap = text[end:a]
            if "\n" in gap or not separator or gap == separator:
                separator = separator if "\n" in gap else gap
                count, end = count + 1, b
                continue
        close()
        start, first, end, count, size, separator = a, body, b, int(hexy), b - body, ""
    close()
    return out


def _b64_keys(text: str) -> list[tuple[int, int]]:
    """The base64 (standard or URL-safe) of exactly 32 bytes with key wording before it."""
    out: list[tuple[int, int]] = []
    for m in _B64_KEY.finditer(text):
        token = m.group().rstrip("=")
        if not _key_like(token):
            continue
        try:
            raw = base64.b64decode(token.replace("-", "+").replace("_", "/") + "=", validate=True)
        except (binascii.Error, ValueError):
            continue
        window = _before(text, m.start(), KEY_FAR_CONTEXT_CHARS)
        segments = _segments(window)
        if len(raw) == 32 and not _names_a_hash(segments) and _key_wording(segments, len(window)):
            out.append((m.start(), m.end()))
    return out


def _wif_ok(token: str) -> bool:
    """base58check of a Bitcoin-style WIF private key (mainnet 0x80 / testnet 0xEF, with or without compression byte)."""
    n = 0
    for c in token:
        n = n * 58 + _B58_VALUE[c]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return (len(raw) in (37, 38) and raw[0] in (0x80, 0xEF)
            and hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:])


def _encoded_keys(text: str) -> list[tuple[int, int]]:
    """WIF keys (checksum verified), extended private keys (xprv...), PEM private-key blocks. A PEM block with no END
    line (a truncated paste) runs to the end of the text."""
    out = [m.span() for m in _WIF.finditer(text) if _wif_ok(m.group())]
    out += [m.span() for m in _XPRV.finditer(text)]
    pos = 0
    while (begin := _PEM_BEGIN.search(text, pos)) is not None:
        close = _PEM_END.search(text, begin.end())
        pos = close.end() if close else len(text)
        out.append((begin.start(), pos))
    return out


# ---------------------------------------------------------------- seed phrases

def _checksum_ok(values: list[int]) -> bool:
    """BIP-39: the last len/3 bits are the first bits of sha256(entropy)."""
    n = len(values)
    bits, v = n // 3, 0
    for value in values:
        v = v << 11 | value
    digest = hashlib.sha256((v >> bits).to_bytes(n * 4 // 3, "big")).digest()
    return digest[0] >> (8 - bits) == v & ((1 << bits) - 1)


def _word_runs(text: str, index: dict[str, int]) -> list[tuple[list[tuple[int, int, int]], int]]:
    """Runs of list words with nothing but non-letters between them, as ([(start, end, value)], delimiter gaps).
    A short label glued to a number ("w1:", "1st") is part of the gap; any other word ends the run."""
    runs: list[tuple[list[tuple[int, int, int]], int]] = []
    run: list[tuple[int, int, int]] = []
    delimited = labels = marker_end = 0
    n = len(text)
    for m in _WORD.finditer(text):
        a, b = m.span()
        value = index.get(m.group().lower())
        if a and text.startswith(_MARKER, a - 1):   # "[REDACTED:private_key]": "private", "key" are
            marker_end = max(text.find("]", b, b + 32), b)   # list words, but not part of any phrase
        if value is None or a < marker_end:
            if (run and a >= marker_end and b - a <= 4
                    and ((a and "0" <= text[a - 1] <= "9") or (b < n and "0" <= text[b] <= "9"))):
                labels += 1
                continue
            if run:
                runs.append((run, delimited))
            run, delimited, labels = [], 0, 0
            continue
        if run:
            gap = text[run[-1][1]:a]
            if (len(gap) <= MNEMONIC_GAP_CHARS and labels <= 1
                    and (gap.isascii() or not any(c.isalpha() for c in gap))):
                delimited += _PLAIN_GAP.fullmatch(gap) is None
                run.append((a, b, value))
                labels = 0
                continue
            runs.append((run, delimited))
        run, delimited, labels = [(a, b, value)], 0, 0
    if run:
        runs.append((run, delimited))
    return runs


def _is_seed(text: str, run: list[tuple[int, int, int]], delimited: int) -> bool:
    n = len(run)
    if n >= MNEMONIC_BARE_RUN_WORDS:
        return True
    if n < MNEMONIC_PARTIAL_WORDS:
        return False
    start, end = run[0][0], run[-1][1]
    if n >= MIN_MNEMONIC_WORDS:
        values = [v for _, _, v in run]
        if any(_checksum_ok(values[i:i + size]) for size in MNEMONIC_SIZES for i in range(n - size + 1)):
            return True
    if ((n >= MIN_MNEMONIC_WORDS or (n >= MNEMONIC_NO_GRAMMAR_WORDS and not delimited))
            and not any(text[a:b].lower() in MNEMONIC_GRAMMAR_WORDS for a, b, _ in run)):
        return True
    if delimited >= MNEMONIC_STRUCTURED_SHARE * (n - 1):
        return True
    # Seed wording before or after the run. "seed", "phrase", "secret" are list words themselves, so a label can be the
    # run's own first words: that counts only when ":" / "=" sets it apart ("seed phrase: abandon ...").
    label = text[start:run[2][0]]
    return bool(_SEED_WORDS.search(_before(text, start, MNEMONIC_CONTEXT_CHARS))
                or _SEED_WORDS.search(_after(text, end, MNEMONIC_CONTEXT_CHARS))
                or ((":" in label or "=" in label) and _SEED_WORDS.search(label)))


def _bridges(text: str, first: list[tuple[int, int, int]], second: list[tuple[int, int, int]]) -> bool:
    """Two close runs that hold one checksum-valid phrase between them ("<6 words> and the rest: <6 words>")."""
    gap = text[first[-1][1]:second[0][0]]
    if len(gap) > MNEMONIC_BRIDGE_CHARS or _MARKER in gap or len(first) + len(second) < MIN_MNEMONIC_WORDS:
        return False
    left = [v for _, _, v in first[-(MNEMONIC_SIZES[-1] - 1):]]
    joined = left + [v for _, _, v in second[:MNEMONIC_SIZES[-1] - 1]]
    split = len(left)
    return any(_checksum_ok(joined[i:i + size]) for size in MNEMONIC_SIZES
               for i in range(max(0, split - size + 1), min(split - 1, len(joined) - size) + 1))


def _mnemonics(text: str) -> list[tuple[int, int]]:
    words = _bip39()
    if not words:
        return []
    runs = _word_runs(text, _word_index(words))
    spans = [(run[0][0], run[-1][1]) for run, delimited in runs if _is_seed(text, run, delimited)]
    spans += [(a[0][0], b[-1][1]) for (a, _), (b, _) in zip(runs, runs[1:]) if _bridges(text, a, b)]
    out: list[tuple[int, int]] = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


# ---------------------------------------------------------------- API keys

def _key_like(token: str) -> bool:
    return any(c.isdigit() for c in token) and any(c.isalpha() for c in token)


def _attached(keyword: re.Match[str], between: str) -> bool:
    """Whether the token after a keyword belongs to it. Explicit wording ("api key") always; "bearer" only directly
    ("Bearer <token>"); a provider name only inside one URL / assignment or with a key / id / token word in between."""
    if keyword.group(1):
        return True
    if keyword.group(2):
        return between.strip(" \t:=\"'") == ""
    return not any(c.isspace() for c in between) or _CREDENTIAL_WORD.search(between) is not None


def _api_keys(text: str) -> list[Span]:
    out = [(m.start(), m.end(), "api_key") for m in _SK_KEY.finditer(text) if _key_like(m.group()[3:])]
    out += [(m.start(), m.end(), "api_key") for m in _PREFIX_KEY.finditer(text)]
    for m in _ASSIGN.finditer(text):
        tok = _API_TOKEN.match(text, m.end())
        if tok and _key_like(tok.group()) and not _HEX64.fullmatch(tok.group()):   # 64 hex: left to the private-key rule
            out.append((tok.start(), tok.end(), "api_key"))
    tokens = [m for m in _API_TOKEN.finditer(text) if _key_like(m.group())]   # one pass; each keyword bisects into it
    token_starts = [m.start() for m in tokens]
    for kw in _API_KEYWORD.finditer(text):
        i = bisect_left(token_starts, kw.end())
        if i == len(tokens):
            break
        tok = tokens[i]
        between = text[kw.end():tok.start()]
        if len(between) > API_KEY_CONTEXT_CHARS or _MARKER in between or not _attached(kw, between):
            continue   # out of range, a marker in between (redact() has to be a fixed point), or not this keyword's token
        out.append((tok.start(), tok.end(), "api_key"))
    return _merged(out)


# ---------------------------------------------------------------- keystore files

def _close(text: str, start: int) -> int | None:
    """Index after the brace matching text[start] == "{", skipping quoted strings; None if unbalanced."""
    depth, quote, i = 0, None, start
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _keystores(text: str) -> list[Span]:
    """The JSON object around each "ciphertext" field that also has a kdf / kdfparams / cipherparams / mac field.
    Unbalanced braces (a truncated paste) run to the end of the text."""
    out: list[Span] = []
    fields = list(_KEYSTORE_FIELD.finditer(text))
    companions = [f.start() for f in fields if f[2].lower() != "ciphertext"]
    if not companions:
        return out
    pos = 0
    for c in fields:
        if c.start() < pos or c[2].lower() != "ciphertext":
            continue
        brace = text.rfind("{", pos, c.start())
        start = c.start() if brace == -1 else brace
        end = (_close(text, start) if brace != -1 else None) or len(text)
        i = bisect_left(companions, start)
        if i < len(companions) and companions[i] < end:
            out.append((start, end, "keystore"))
            pos = end
        elif end == len(text):
            break   # no companion field anywhere after this one: later ciphertext fields cannot qualify either
    return out


# ---------------------------------------------------------------- numbers, halves, passwords

def _decimal_keys(text: str) -> list[tuple[int, int]]:
    """A 70..78 digit integer in [2^224, n): a private key written in decimal, unless its label names a number
    ("token id 7781...", "#7781...", "amount: ...")."""
    out: list[tuple[int, int]] = []
    for m in _DECIMAL.finditer(text):
        if not (1 << 224) <= int(m.group()) < _SECP256K1_N or (m.start() and text[m.start() - 1] == "#"):
            continue
        labels = _segments(_before(text, m.start(), KEY_CONTEXT_CHARS))[-2:]
        if not any(s in DECIMAL_ID_LABELS or _is_label(s, HASH_LABELS) for s, _ in labels):
            out.append(m.span())
    return out


def _half_keys(text: str) -> list[tuple[int, int]]:
    """Two 32-hex halves at most HALF_KEY_GAP_CHARS apart with key wording before the first or between them."""
    halves = [m for m in _HEX32.finditer(text) if _key_like(m.group(1))]
    out: list[tuple[int, int]] = []
    for first, second in zip(halves, halves[1:]):
        gap = text[first.end():second.start()]
        if len(gap) > HALF_KEY_GAP_CHARS or _MARKER in gap:
            continue
        window = _before(text, first.start(), KEY_FAR_CONTEXT_CHARS)
        segments = _segments(window)
        if not _names_a_hash(segments) and (_key_wording(segments, len(window)) or _key_wording(_segments(gap), len(gap))):
            out += [first.span(), second.span()]
    return out


def _passwords(text: str) -> list[Span]:
    """The value after "password is" / "password:" / "pwd=" when it is long enough and holds a digit or a symbol.
    Code is not a password: a call or a placeholder ("params.get(..)", "<hidden>"), or a name with no digit in it
    ("phone_secret", "config.MIN_PASSWORD_LEN")."""
    out: list[Span] = []
    for m in _PASSWORD.finditer(text):
        a = m.start(1)
        value = m.group(1).rstrip(".,;:!?)]}")
        if (len(value) < PASSWORD_MIN_CHARS or value.isalpha() or "(" in value or value[0] in "<{[$%"
                or (_IDENTIFIER.fullmatch(value) and not any(c.isdigit() for c in value))):
            continue
        out.append((a, a + len(value), "password"))
    return out


# ---------------------------------------------------------------- derived views

def _derived(text: str, depth: int) -> list[Span]:
    """Spans found in the rewrites of `text` (module docstring), as positions in `text`."""
    norm, index = _normalized(text)
    out: list[Span] = []
    if index is not None:
        out += _find_raw(norm)   # markers kept: _before() must still cut at them (redact() is a fixed point)
    masked = _MARKER_RE.sub(lambda m: _MASK * len(m.group()), norm) if _MARKER in norm else norm
    if _bip39() and _has_words(masked, VIEW_MIN_WORDS):
        out += [(a, b, "mnemonic") for view in (masked.translate(_ROT13), _WORD.sub(lambda m: m.group()[::-1], masked))
                for a, b in _mnemonics(view)]
        out += [(a, b, "mnemonic") for a, b in _fuzzy_mnemonics(masked)]
        folded, back = _folded(masked)
        foreign = [(a, b) for lang in OTHER_BIP39 for a, b in _foreign_mnemonics(folded, lang)]
        out += [(a, b, "mnemonic") if back is None else (back[a], back[b - 1] + 1, "mnemonic") for a, b in foreign]
    if depth < DECODE_DEPTH:
        out += _decoded(masked, depth)
    if index is not None:
        out = [(index[a], index[b - 1] + 1, kind) for a, b, kind in out if b > a]
    return out


_MARKER_RE = re.compile(r"\[REDACTED:[a-z_]+\]")
_ROT13 = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                       "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")


def _has_words(text: str, n: int) -> bool:
    for i, _ in enumerate(_WORD.finditer(text), 1):
        if i >= n:
            return True
    return False


def _normalized(text: str) -> tuple[str, list[int] | None]:
    """NFKC of each character, zero-width characters dropped, with the original index of every output character;
    (text, None) when that changes nothing."""
    if text.isascii():
        return text, None
    chars: list[str] = []
    index: list[int] = []
    for i, c in enumerate(text):
        if c in _ZERO_WIDTH:
            continue
        n = c if c.isascii() else unicodedata.normalize("NFKC", c)
        chars.append(n)
        index.extend([i] * len(n))
    norm = "".join(chars)
    return (text, None) if norm == text else (norm, index)


def _unaccented(text: str) -> str:
    return "".join(x for x in unicodedata.normalize("NFKD", text) if not unicodedata.combining(x))


def _folded(text: str) -> tuple[str, list[int] | None]:
    """Accents removed ("ábaco" and "a" + combining accent -> "abaco"), with the index in `text` of every character;
    (text, None) when that changes nothing."""
    if text.isascii():
        return text, None
    chars: list[str] = []
    index: list[int] = []
    for i, c in enumerate(text):
        if c.isascii():
            chars.append(c)
        elif unicodedata.combining(c):
            continue
        else:
            d = _unaccented(c)
            chars.append(d if len(d) == 1 else c)
        index.append(i)
    folded = "".join(chars)
    return (text, None) if folded == text else (folded, index)


@cache
def _foreign_index(lang: str) -> dict[str, int]:
    """Folded word -> its 11-bit value (its line in the official list) for another BIP-39 language; {} if missing."""
    try:
        from importlib.resources import files
        words = files("eth_account.hdaccount").joinpath(f"wordlist/{lang}.txt").read_text(encoding="utf-8-sig").split()
    except Exception:  # noqa: BLE001 - package layout changed: the other languages are a best effort
        _log.warning("secret_scan: BIP-39 %s wordlist not found", lang)
        return {}
    index = {_unaccented(w): i for i, w in enumerate(words)}
    return index if len(words) == 2048 and len(index) == 2048 else {}


def _foreign_mnemonics(text: str, lang: str) -> list[tuple[int, int]]:
    index = _foreign_index(lang)
    if not index:
        return []
    return [(run[0][0], run[-1][1]) for run, _ in _word_runs(text, index) if len(run) >= MIN_MNEMONIC_WORDS]


@cache
def _prefix_index() -> dict[str, int]:
    exact = _word_index(_bip39())
    return {w[:PREFIX_CHARS]: v for w, v in exact.items() if len(w) > PREFIX_CHARS}


@cache
def _typo_index() -> dict[str, frozenset[int]]:
    """Each list word and each of its one-letter deletions -> the values it can stand for (symmetric delete)."""
    found: dict[str, set[int]] = {}
    for w, v in _word_index(_bip39()).items():
        for variant in {w, *(w[:i] + w[i + 1:] for i in range(len(w)))}:
            found.setdefault(variant, set()).add(v)
    return {k: frozenset(v) for k, v in found.items()}


def _fuzzy_value(word: str, exact: dict[str, int]) -> int | None:
    """The list word a typed word stands for: itself, its unique 4-letter prefix, or the only word one edit away."""
    value = exact.get(word)
    if value is not None:
        return value
    if len(word) == PREFIX_CHARS and (value := _prefix_index().get(word)) is not None:
        return value
    if len(word) < TYPO_MIN_LEN:
        return None
    typos, words = _typo_index(), _word_list()
    found = set(typos.get(word, ()))
    for i in range(len(word)):
        found.update(typos.get(word[:i] + word[i + 1:], ()))
    found = {v for v in found if _one_edit(word, words[v])}   # symmetric delete also yields some two-edit pairs
    return found.pop() if len(found) == 1 else None


@cache
def _word_list() -> tuple[str, ...]:
    return tuple(sorted(_bip39()))


def _one_edit(a: str, b: str) -> bool:
    """One insertion, deletion, substitution or swap of two neighbours turns a into b."""
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    if len(a) < len(b):
        return a[i:] == b[i + 1:]
    return a[i + 1:] == b[i + 1:] or (a[i + 2:] == b[i + 2:] and a[i:i + 2] == b[i:i + 2][::-1])


def _fuzzy_mnemonics(text: str) -> list[tuple[int, int]]:
    """Checksum-valid 12..24 word windows of a run of fuzzy list words (one repeated filler word allowed between)
    separated like words in a sentence, holding at least one inexact word (exact runs are the raw rules' job)."""
    exact = _word_index(_bip39())
    out: list[tuple[int, int]] = []
    run: list[tuple[int, int, int, bool]] = []   # (start, end, value, inexact)
    filler, prev = None, 0

    def flush() -> None:
        values = [v for _, _, v, _ in run]
        loose = [0]   # loose[i]: inexact words among run[:i] (typo'd, prefixes, or followed by the filler)
        for _, _, _, inexact in run:
            loose.append(loose[-1] + inexact)
        for size in MNEMONIC_SIZES:
            out.extend((run[i][0], run[i + size - 1][1]) for i in range(len(run) - size + 1)
                       if loose[i + size] > loose[i] and _checksum_ok(values[i:i + size]))

    for m in _WORD.finditer(text):
        a, b = m.span()
        word = m.group().lower()
        gap = text[prev:a]
        if run and not _PLAIN_GAP.fullmatch(gap):   # a phrase is written as words: code and lists end the run
            flush()
            run, filler = [], None
        value = _fuzzy_value(word, exact)
        if value is not None:
            run.append((a, b, value, word not in exact))
        elif run and len(word) <= FILLER_MAX_CHARS and filler in (None, word):
            filler = word
            run[-1] = (*run[-1][:3], True)
        else:
            flush()
            run, filler = [], None
        prev = b
    flush()
    return out


def _decoded(text: str, depth: int) -> list[Span]:
    """base64 / hex tokens whose decoded text holds a secret: the whole token, with the inner secret's kind."""
    out: list[Span] = []
    tried = 0
    for m in _ENCODED.finditer(text):
        token = m.group()
        if len(token) > DECODE_MAX_CHARS:
            continue
        if tried >= DECODE_MAX_TOKENS:
            break
        tried += 1
        inner = _as_text(_decoding(token))
        found = find(inner, depth + 1) if inner else []
        if found:
            out.append((m.start(), m.end(), found[0][2]))
    return out


def _decoding(token: str) -> bytes | None:
    """Hex (an even run of hex digits, 0x allowed) or base64 (standard or URL-safe, padding optional)."""
    prefixed = token[:2] in ("0x", "0X")
    body = token[2:] if prefixed else token
    if len(body) % 2 == 0 and _HEX_ONLY.fullmatch(body):
        return bytes.fromhex(body)
    if prefixed:
        return None
    body = body.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _as_text(raw: bytes | None) -> str | None:
    if not raw or len(raw) < DECODE_MIN_CHARS // 2:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return text if printable >= DECODE_PRINTABLE_SHARE * len(text) else None


def redact(text: str) -> str:
    """text with every secret span replaced by a fixed marker (overlapping spans become one marker).
    The output is scanned again until nothing is found: a secret glued to another one ("<token>-----BEGIN ...") only
    gets its boundary once its neighbour is a marker, and redact(redact(x)) == redact(x) has to hold."""
    for _ in range(REDACT_MAX_PASSES):
        spans = find(text)
        if not spans:
            break
        parts, last = [], 0
        for start, end, kind in spans:
            if start < last:
                last = max(last, end)
                continue
            parts.append(text[last:start])
            parts.append(REDACTION.format(kind=kind))
            last = end
        parts.append(text[last:])
        text = "".join(parts)
    return text


_KIND_TEXT = {"private_key": "a private key", "mnemonic": "a seed phrase", "api_key": "an API key",
              "keystore": "a wallet keystore file", "password": "a password"}


def run(index: int, text: str) -> list:
    """Tier 5 admission: a secret in any segment rejects the request before any model or log sees it."""
    from .models import Finding, Severity
    if not _bip39():   # fail closed: without the wordlist a pasted seed phrase would pass unseen
        return [Finding(TIER, "secret_scan_unavailable", Severity.REJECT, index,
                        "the seed-phrase check is unavailable (BIP-39 wordlist missing), so input is not accepted")]
    kinds = sorted({kind for _, _, kind in find(text)})
    if not kinds:
        return []
    what = " and ".join(_KIND_TEXT[k] for k in kinds)
    return [Finding(TIER, "secret_in_input", Severity.REJECT, index,
                    f"input looks like it contains {what}; remove it. Never type or paste secrets here: keep them "
                    "in Account > Secrets, which no model reads")]
