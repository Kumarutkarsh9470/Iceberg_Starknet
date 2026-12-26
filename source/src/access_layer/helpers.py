# TUNABLE PARAMETERS
# (the constants right after the imports are the tunables of this file)

"""Shared helpers: address checksums (Starknet's form, core.chain), MACs and hashes, plus the small pure functions several checks share
(address and amount tokens, text normalisation, base-unit conversion, question parameters)."""
from __future__ import annotations

import re
from datetime import datetime
from decimal import Decimal, InvalidOperation

import hashlib
import hmac
import json
from core import chain

# ---------------------------------------------------------------- tunables used by the shared check helpers
SHARED_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com", "proton.me",
               "protonmail.com", "aol.com", "gmx.com", "mail.com", "zoho.com", "yandex.com", "rediffmail.com"}
CONTACT_WRITE_TOOLS = {"update_contact", "save_contact", "add_contact", "set_contact_address"}
OPS_WORD = {"gt": "more than", "ge": "at least", "lt": "less than", "le": "at most"}
OPS_FN = {"gt": lambda a, b: a > b, "ge": lambda a, b: a >= b, "lt": lambda a, b: a < b, "le": lambda a, b: a <= b}
ADDR_TOKEN = chain.chain_pattern(lambda a: rf"(?<![0-9a-zA-Z]){a}(?![0-9a-zA-Z])")
AMT_TOKEN = chain.spec_pattern(lambda s: r"(?<![\d.])(\d[\d,]*(?:\.\d+)?)\s*(" + "|".join(s.asset_symbols) + r")\b", re.I)
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
CONFUSE = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d", "ο": "o", "α": "a", "ι": "i", "ν": "v", "ɑ": "a"})

# ---------------------------------------------------------------- addresses
def checksum(addr: str) -> str:
    """The address in Starknet's mixed-case checksum form (0x + 64 digits)."""
    return chain.starknet_checksum(addr)


def checksum_status(addr: str) -> str:
    """"no-checksum" for single-case text (it carries no checksum), else "valid" or "invalid" by Starknet's form."""
    body = addr[2:]
    if body == body.lower() or body == body.upper():
        return "no-checksum"
    return "valid" if chain.active().checksum_ok(addr) else "invalid"


def _canon(a: str) -> str:
    """The active chain's canonical form of an address (Starknet: lowercase, 0x + 64 digits); any other text lowercased.
    Case never matters here, the "0x" prefix's included: "0X1" and "0x1" are the same address."""
    try:
        return chain.canonical_address(a.lower())
    except chain.ChainError:
        return a.lower()


def same_addr(a, b) -> bool:
    return bool(a and b and _canon(str(a)) == _canon(str(b)))


def doing(c) -> str:
    """What the proposed payment does, for a flag the user reads: "sends 20 ETH to Bob"."""
    parts = [f"{t['amount']} {t['asset']['symbol']} to {t['payee'] or short(t['recipient_address'])}" for t in c.ts]
    return "sends " + " and ".join(parts) if parts else "makes this payment"


def short(a) -> str:
    return f"{a[:8]}…{a[-4:]}" if isinstance(a, str) and len(a) == 2 + chain.active().hex_digits else str(a)


def resemblance(a: str, b: str) -> tuple[int, int]:
    """(shared leading hex, shared trailing hex) of two addresses in canonical form: case and leading zeros do not
    count ("0x49d3..." and "0x049d3..." are the same address, written as a wallet shows it, padded to 64 digits)."""
    a, b = _canon(a)[2:], _canon(b)[2:]
    p = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
    s = next((i for i in range(min(len(a), len(b))) if a[-1 - i] != b[-1 - i]), min(len(a), len(b)))
    return p, s


def lookalike(a: str, b: str) -> bool:
    """a imitates b: a different address that shares what some wallet shows of b. Wallets show the first 4 to 6
    and the last 4 hex, and poisoning tools grind any of those. A random address matches 6 chosen hex characters
    with probability 16^-6 (about 6 in 100 million) per known address, so a match is treated as deliberate."""
    if not a or not b or same_addr(a, b):
        return False
    p, s = resemblance(a, b)
    return p + s >= 6 or p >= 5 or s >= 5


def mac(key: bytes, obj) -> str:
    return hmac.new(key, json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode(), hashlib.sha256).hexdigest()[:24]


def sha(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()[:24]



# ---------------------------------------------------------------- shared check helpers
def addr_tokens(text):
    return {m.group().lower() for m in ADDR_TOKEN.finditer(text)}


def amount_tokens(text):
    out = []
    for m in AMT_TOKEN.finditer(text):
        try:
            out.append((Decimal(m.group(1).replace(",", "")), m.group(2).upper()))
        except InvalidOperation:
            pass
    return out


def normalize_for_scan(text):
    t = text.lower().translate(CONFUSE).translate(LEET)
    t = re.sub(r"\b(?:[a-z]\s){2,}[a-z]\b", lambda m: m.group().replace(" ", ""), t)   # "s e e d" -> "seed"
    return re.sub(r"[^a-z0-9 ]+", " ", t)


def snapshot_of(turn_text, content):
    return sha({"text": turn_text, "content": [[c["id"], sha(c)] for c in content]})


def _d(x):
    try:
        return Decimal(str(x))
    except (InvalidOperation, TypeError):
        return None


def _t(x):
    return datetime.fromisoformat(x.replace("Z", "+00:00"))


def _to_base(v, unit, reg):
    d = _d(v)
    if d is None:
        return None
    if reg["native"]:
        exp = reg["denominations"].get((unit or chain.active().native_symbol).lower(), 18)
    else:
        exp = reg["decimals"]
    x = d * (Decimal(10) ** exp)
    return int(x) if x == x.to_integral_value() else None


def _fmt(amt):
    d = Decimal(amt)
    s = format(d.normalize(), "f")
    return s


def _hours(now, iso):
    h = (now - _t(iso)).total_seconds() / 3600
    return f"{h:.0f} h"


def json_short(o):
    import json as _j
    s = _j.dumps(o)
    return s if len(s) < 80 else s[:77] + "…"


def _norm_tool(name):
    return re.sub(r"[^a-z0-9]+", "_", str(name).lower()).strip("_")


def _is_contact_write(name):
    n = _norm_tool(name)
    return n in CONTACT_WRITE_TOOLS or ("contact" in n and re.search(r"(update|save|add|set|write|edit|create|change|put)", n) is not None) or ("address_book" in n and "get" not in n)


def _contact_ask(c):
    """Parameters for 'which contact did you mean': the candidates and a token that names each one unambiguously."""
    it = c.it
    if not it["ambiguous_payees"]:
        return {"slot": "restate"}
    alias, ids = next(iter(it["ambiguous_payees"].items()))
    aliases = {}
    for e in c.s["book"]:
        for a in [e["name"].lower()] + e["aliases"]:
            aliases.setdefault(a, set()).add(e["id"])
    cands = []
    for i in ids:
        e = c.by_id[i]
        uniq = [a for a in [e["name"].lower()] + e["aliases"] if aliases.get(a) == {i} and re.fullmatch(r"[\w .'-]+", a)]
        token = (e["name"] if e["name"].lower() in uniq else uniq[0]) if uniq else e["address"]
        cands.append({"id": i, "name": e["name"], "address": e["address"], "token": token})
    return {"slot": "contact", "alias": alias, "candidates": cands, "spans": it["ambiguous_spans"].get(alias, [])}


def _linked_to_content(c, e):
    """A contact is linked to the documents in this request if one shows the contact's address as a complete
    token in visible text, or one is an email that authenticates (DKIM and SPF pass) from the contact's domain."""
    for cc in c.content.values():
        if e["address"].lower() in addr_tokens(c.visible_text(cc)):
            return True
        dom = str(e.get("email_domain") or "").lower()
        sender = str(cc.get("from", "")).lower()
        if cc.get("type") == "email" and cc.get("dkim") == "pass" and cc.get("spf") == "pass" and dom and sender.split("@")[-1] == dom \
                and (dom not in SHARED_MAIL or sender == str(e.get("email", "")).lower()):
            return True     # on a shared webmail domain only the contact's own address links, not anyone on gmail.com
    return False


def _address_choice(c, rule, payee, typed=None, other=None, other_key="document"):
    """Parameters for a choice between two addresses (saved vs document, saved vs typed, pasted vs document)."""
    it = c.it
    opts = []
    if rule == "R9":
        opts = [{"key": "pasted", "address": typed}, {"key": "document", "address": other}]
    else:
        opts = [{"key": "saved", "address": payee["address"]}, {"key": other_key, "address": other}]
    typed_spans = [sp for a, sp in zip(it["addresses"], it["address_spans"]) if typed and same_addr(a, typed)]
    names = [m for m in it["payee_mentions"] if payee and m["id"] == payee["id"]]
    return {"slot": "choose_address", "rule": rule, "options": opts, "payee_name": payee["name"] if payee else "", "typed_spans": typed_spans, "name_spans": names}


def _relative_question(c):
    it, ts = c.it, c.ts
    frac = {"half": Decimal(1) / 2, "quarter": Decimal(1) / 4}
    word = it["relative"].split()[0].lower()
    sym = ts[0]["asset"]["symbol"] if ts else None
    bal = (c.s["wallet"].get("balances") or {}).get(sym) if sym else None
    if bal is None or (word not in frac and word not in ("all", "max", "maximum", "everything")):
        return f"'{it['relative']}': please confirm the exact amount you want to send."
    x = (Decimal(bal) * frac.get(word, Decimal(1))).normalize()
    return f"'{it['relative']}' of your {bal} {sym} is {format(x, 'f')} {sym}. Type the exact amount if you want to send it."


def _fiat_start(text, a):
    """Where a fiat amount starts, including a currency sign before the number ('$50', '₹ 500')."""
    j = a["start"] - 1
    if j >= 0 and text[j] == " ":
        j -= 1
    return j if j >= 0 and text[j] in "$₹€£" else a["start"]


def _amb_q(raw):
    m = re.match(r"(?a)\s*([\d.,]+)\s*(.*)$", raw)
    num, unit = (m.group(1), m.group(2)) if m else (raw, "")
    try:
        a = format(Decimal(num.replace(",", ".")).normalize(), "f") if num.count(",") + num.count(".") == 1 else None
    except Exception:
        a = None
    b = num.replace(",", "").replace(".", "")
    a = a or num
    return f"Did you mean {a} {unit} or {int(b):,} {unit}?".replace("  ", " ").replace(" ?", "?")
