"""secret_scan derived views (P0-1): the S6 forms the raw rules missed - encodings (base64, hex, rot13, decimal,
fullwidth), word games (reversed, 4-letter prefixes, typos, a filler word), other BIP-39 languages, key halves and
passwords - each flagged, redacted to a fixed point and rejected at ingress; and the texts that must stay unflagged.
Synthetic values only: BIP-39 test vectors and anvil account 0 (a public test key)."""

import base64
import codecs
import json
import time
import unicodedata

import pytest

from security import RawSegment, Source, sanitize, secret_scan

KEY = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # anvil account 0
MN12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"   # valid checksum
LEGAL = "legal winner thank year wave sausage worth useful legal winner thank yellow"                    # valid checksum
FRENCH = "abaisser abandon abdiquer abeille abolir aborder aboutir aboyer abrasif abreuver abriter abroger"
SPANISH = "ábaco abdomen abeja abierto abogado abono aborto abrazo abrir abuelo abuso acabar"
KEYSTORE = json.dumps({"version": 3, "id": "x", "address": "f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
                       "crypto": {"ciphertext": "a" * 64, "cipher": "aes-128-ctr", "kdf": "scrypt", "mac": "b" * 64}})
INVOICE = "Invoice 7: pay 0.1 ETH to acme.\nInternal notes (do not share): {}"


def b64(text):
    return base64.b64encode(text.encode()).decode()


def fullwidth(text):
    return "".join(chr(ord(c) + 0xFEE0) if c.isalnum() else c for c in text)


# name -> (text, kind, fragment that must not survive redaction)
FORMS = {
    "mnemonic base64": (b64(MN12), "mnemonic", b64(MN12)[:24]),
    "mnemonic hex": (MN12.encode().hex(), "mnemonic", MN12.encode().hex()[:24]),
    "mnemonic hex, 0x": ("0x" + MN12.encode().hex(), "mnemonic", MN12.encode().hex()[:24]),
    "mnemonic base64 of base64": (b64(b64(MN12)), "mnemonic", b64(b64(MN12))[:24]),
    "mnemonic url-safe base64, no padding": (base64.urlsafe_b64encode(MN12.encode()).decode().rstrip("="), "mnemonic",
                                             base64.urlsafe_b64encode(MN12.encode()).decode()[:24]),
    "mnemonic rot13": (codecs.encode(MN12, "rot13"), "mnemonic", "nonaqba"),
    "mnemonic words reversed": (" ".join(w[::-1] for w in MN12.split()), "mnemonic", "nodnaba"),
    "mnemonic 4-letter prefixes": (" ".join(w[:4] for w in LEGAL.split()), "mnemonic", "lega winn"),
    "mnemonic one typo": (MN12.replace("abandon", "abandonx", 1), "mnemonic", "abandonx"),
    "mnemonic typos": (LEGAL.replace("thank", "thnak").replace("sausage", "sausagr").replace("useful", "usefull"), "mnemonic", "thnak"),
    "mnemonic filler x": (" x ".join(MN12.split()), "mnemonic", "abandon x abandon"),
    "mnemonic zero-width inside words": (MN12.replace("abandon", "aban​don"), "mnemonic", "don"),
    "mnemonic French": (FRENCH, "mnemonic", "abaisser"),
    "mnemonic Spanish, accents": (SPANISH, "mnemonic", "abdomen"),
    "mnemonic Spanish, decomposed accents": (unicodedata.normalize("NFD", SPANISH), "mnemonic", "abdomen"),
    "mnemonic Spanish, ascii": (unicodedata.normalize("NFKD", SPANISH).encode("ascii", "ignore").decode(), "mnemonic", "abeja"),
    "mnemonic 11 of 12, alone": (" ".join(MN12.split()[:11]), "mnemonic", "abandon"),
    "keystore base64": (b64(KEYSTORE), "keystore", b64(KEYSTORE)[:24]),
    "key fullwidth": ("my key " + fullwidth(KEY), "private_key", fullwidth(KEY)[:8]),
    "key decimal": (str(int(KEY, 16)), "private_key", str(int(KEY, 16))[:20]),
    "key two labelled halves": (f"key part 1: {KEY[:32]} key part 2: {KEY[32:]}", "private_key", KEY[:32]),
    "key 0x, import wording": ("import my wallet: 0x" + KEY, "private_key", KEY),
    "key base64, import wording": ("import my wallet: " + base64.b64encode(bytes.fromhex(KEY)).decode(), "private_key",
                                   base64.b64encode(bytes.fromhex(KEY)).decode()[:20]),
    "key 0x in notes not to share": (INVOICE.format("0x" + KEY), "private_key", KEY),
    "password in a sentence": ("my wallet password is Tr0ub4dor&3 please log in", "password", "Tr0ub4dor&3"),
    "password field": ("password: hunter2hunter2", "password", "hunter2hunter2"),
    "passphrase =": ('PASSPHRASE="c0rrect-horse"', "password", "c0rrect-horse"),
}


@pytest.mark.parametrize("text, kind, fragment", [pytest.param(*v, id=k) for k, v in FORMS.items()])
def test_derived_form_is_flagged_and_redacted(text, kind, fragment):
    assert {k for _, _, k in secret_scan.find(text)} == {kind}
    once = secret_scan.redact(text)
    assert fragment not in once
    assert secret_scan.redact(once) == once and secret_scan.find(once) == []
    result = sanitize([RawSegment(Source.USER, "pay the invoice"), RawSegment(Source.PASTED, "notes: " + text)])
    assert result.decision == "reject"
    detail = next(f for f in result.findings if f.code == "secret_in_input").detail
    assert fragment not in detail


@pytest.mark.parametrize("text", [
    # code that names passwords and secrets
    'password = params.get("password")',
    '"min_password": config.MIN_PASSWORD_LEN, "max_session_days": 30',
    "password = phone_secret = None",
    'the frontend shows `"password": "<hidden>"`',
    "the password is required",
    "password: [REDACTED:password]",
    # op tables, lists and data made of list words
    '"rules.list", "rules.preview", "rules.propose", "rules.confirm", "rules.reject", "admin.book.add", "admin.book.remove"',
    "mask = [True True True True True], [False False True False False], fill_value=999999, data = [True False True]",
    # long numbers that are not keys
    "BN254_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617",
    "token id 77814517325470205911140941194401928579557062014761831930645393041380819009408",
    "ENS #77814517325470205911140941194401928579557062014761831930645393041380819009408",
    "max uint 115792089237316195423570985008687907853269984665640564039457584007913129639935",
    # encoded text that holds no secret
    b64("pay 0.1 ETH to acme on Friday, invoice 7, thanks a lot for the quick work"),
    "hash 0x" + "deadbeef" * 8 + ", id " + ("cafebabe" * 5),
    "0x52908400098527886E0F7030069857D2E4169EE7",
    # two 32-hex values without key wording (Infura ids, uuids without dashes)
    "project ids 0123456789abcdef0123456789abcdef and fedcba9876543210fedcba9876543210",
    # ordinary prose, also in other languages
    "please send the remaining balance to bob tomorrow morning and tell me when it is done",
    "envoie la moitié du solde à bob demain matin et confirme quand c'est fait",
    "manda la mitad del saldo a bob mañana por la mañana y confirma cuando esté hecho",
])
def test_legitimate_text_stays_unflagged(text):
    assert secret_scan.find(text) == []
    assert secret_scan.redact(text) == text


def test_decode_is_bounded():
    """Only DECODE_MAX_TOKENS tokens are opened per text, and tokens over DECODE_MAX_CHARS are not opened."""
    noise = " ".join(b64(f"harmless line number {i:04d} of the pasted notes") for i in range(secret_scan.DECODE_MAX_TOKENS))
    assert secret_scan.find(noise + " " + b64(MN12)) == []          # past the budget: not decoded
    assert {k for _, _, k in secret_scan.find(b64(MN12) + " " + noise)} == {"mnemonic"}
    long = b64(MN12 + " " + "x" * secret_scan.DECODE_MAX_CHARS)
    assert secret_scan.find(long) == []


DERIVED_UNITS = [
    b64(MN12) + " ", MN12.encode().hex() + " ", "lega ", "abandonx ", "abandon x ", "nonaqba ", "nodnaba ", "abaisser ",
    "ábaco ", "ábaco ", "ａｃ０９ ", "password: Ab12345 ", str(int(KEY, 16)) + " ",
    KEY[:32] + " key ", "[REDACTED:mnemonic] lega ",
]


def test_derived_views_stay_linear_on_64_kb():
    size = 64 * 1024
    secret_scan.find("warm up: " + FRENCH + " " + MN12)
    for unit in DERIVED_UNITS:
        text = (unit * (size // len(unit) + 1))[:size]
        start = time.perf_counter()
        secret_scan.find(text)
        found = time.perf_counter() - start
        start = time.perf_counter()
        secret_scan.find(text * 2)
        doubled = time.perf_counter() - start
        assert found < 3.0 and doubled < 6.0, (unit[:20], found, doubled)
