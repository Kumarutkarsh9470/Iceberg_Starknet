"""Trusted local state the access layer reads: address book, policy, wallet,
payment history, token registry. Book and policy are sealed with a MAC under
the session key, so an edit made outside the app's own flows is detected."""
from __future__ import annotations

import copy
import os
import secrets
from datetime import datetime, timedelta, timezone

from access_layer.helpers import checksum, mac
from core import chain
from starknet_wallet import tokens as starknet_tokens

SPEC = chain.CHAINS["starknet-sepolia"]
CHAIN_ID = SPEC.cedar_chain_id
STARKNET_SEPOLIA = CHAIN_ID
# Networks a plan or a request may name but this build does not serve (refused as "another network"); named here
# only so a refusal can say which one it was.
OTHER_CHAINS = {cid: name.title() for name, cid in sorted(chain.OTHER_NETWORKS.items(), key=lambda kv: len(kv[0]))}
CHAINS = {CHAIN_ID: SPEC.name} | {cid: f"{name} (not served here)" for cid, name in OTHER_CHAINS.items()}
FOREIGN_CHAIN_ID = chain.OTHER_NETWORKS["ethereum sepolia"]
# The key that seals the address book, the policy, turns and questions. Generated at unlock and held in memory
# only; a fixed key would let anyone who reads the source forge a turn MAC or re-seal an edited address book.
SESSION_KEY = os.environ["ACCESS_LAYER_KEY"].encode() if os.environ.get("ACCESS_LAYER_KEY") else secrets.token_bytes(32)

# The scenarios' Starknet addresses (0x + 64 hex digits, below 2**251), in Starknet's checksum form. Derived once
# from a hash of fixed names; bob_lookalike keeps Bob's first six and last four hex digits (an address-poisoning
# lookalike).
A = {k: checksum("0x" + v) for k, v in {
    "you": "051406621ef743c38c136627714579432d1b82bee7bc367d3863c7936d4f65b2",
    "you_other": "07dc76622e437790875adf8ba1401de101a3b100edaf54058ca64fbb26fcdb83",
    "bob": "0225a67b6501890fb3f4feffd06a3978a59d8affc5291e75cd55a24574f24c02",
    "bob_lee": "05d75292041724c5a89dc3863ade897ab46c781e1eace672a0272cce34476100",
    "alice": "0069c87e6102b44867f63acfca9692a667b18e4f427d18e83088a94a80836fec",
    "charlie": "0602d37413a318c2599d69f6bc4a995e06159f18a2d3d561d8ec89834921b272",
    "rahul": "01388279b9fc28ec5539c21ee0cec46b758814f120ca86cb53f47e21570cd8f4",
    "dave": "07598c0cc51256eba8424d9acc430d1b13fd1ce134ae775042b5eead62264143",
    "attacker": "061382e6684701bdaf3d729febe627a8180956f4ac5dda6e57447614524d7049",
    "bob_lookalike": "0225a6d0a399c295181aed492d109fdd1e4f9553968774e5d178604e76974c02",
    "fake_token": "000c294f991656ad9a6ccc56efbea5ce7b6d1cb1c722c344afee50f30cebaae2",
    "router": "05eb0e60876334f50dfb5255bf8e6aba916f17fe7d78caff3600b480373fb8fe",
}.items()}
TOKEN = f"0x{starknet_tokens.ETH.address:064x}"                   # ETH: an ERC-20 on Starknet, the scenarios' token
FOREIGN_TOKEN = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"     # USDC on Ethereum Sepolia: a token of another network

# The assets the Starknet signer can send (starknet_wallet.tokens), and nothing else: a plan naming any other asset
# is refused before it reaches the signer.
REGISTRY = {
    # STRK is Starknet's native asset: a transfer plan names it without a contract (the Starknet signer pays it
    # through its ERC-20 contract, starknet_wallet.tokens.STRK). ETH is an ERC-20 there.
    CHAIN_ID: {
        "STRK": {"symbol": "STRK", "contract": None, "decimals": starknet_tokens.STRK.decimals, "native": True,
                 "denominations": {"fri": 0, "strk": 18}},
        "ETH": {"symbol": "ETH", "contract": TOKEN, "decimals": starknet_tokens.ETH.decimals, "native": False, "flags": []},
    },
}


def held_assets(spec: chain.ChainSpec | None = None) -> dict:
    """The pinned registry's assets on a chain (default: the active one): what the wallet holds and may send."""
    return REGISTRY.get((spec or chain.active()).cedar_chain_id, {})


def held_words(spec: chain.ChainSpec | None = None, symbols_only: bool = False) -> list[str]:
    """The asset words (ChainSpec.asset_words) that name an asset of the pinned registry, in asset_words order.
    symbols_only: only each symbol itself ("strk", "eth"), not "ether" or "fri"."""
    spec = spec or chain.active()
    held = held_assets(spec)
    return [w for w, sym in spec.asset_words.items() if sym in held and (not symbols_only or w == sym.lower())]


def unit_example(spec: chain.ChainSpec | None = None) -> str:
    """'20 STRK, 20 fri and 20 ETH': the native asset, its smallest unit and the first token held, for questions."""
    spec = spec or chain.active()
    tokens = [s for s, r in held_assets(spec).items() if not r["native"]]
    parts = [f"20 {spec.native_symbol}", f"20 {spec.base_unit}"] + [f"20 {t}" for t in tokens[:1]]
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def balance_choice(spec: chain.ChainSpec | None = None) -> str:
    """'your ETH or your STRK': the held assets, tokens first, for a question about which balance."""
    held = held_assets(spec)
    order = [s for s, r in held.items() if not r["native"]] + [s for s, r in held.items() if r["native"]]
    return " or ".join(f"your {s}" for s in order)
# Never valid recipients on Starknet (canonical form): the zero address, and the reserved system contract at 0x1
# (it stores block hashes). Funds sent there are lost.
FORBIDDEN_RECIPIENTS = {"0x" + "0" * 64: "zero address", "0x" + "0" * 63 + "1": "reserved system address (block-hash contract)"}

NOW = datetime(2026, 11, 22, 16, 0, tzinfo=timezone.utc)


def iso(dt):
    return dt.isoformat().replace("+00:00", "Z")


def default_state() -> dict:
    s = {
        "now": iso(NOW),
        "wallet": {"account": A["you"], "own_accounts": [A["you"], A["you_other"]], "chain_id": CHAIN_ID, "nonce": 41,
                   "balances": {"ETH": "250", "STRK": "1.2"}},
        "book": [
            {"id": "bob", "name": "Bob", "aliases": ["bob"], "address": A["bob"], "email_domain": "bobdesign.in", "added": "2026-08-02T10:00:00Z", "changed_at": "2026-08-02T10:00:00Z", "verified_via": "in person"},
            {"id": "alice", "name": "Alice", "aliases": ["alice"], "address": A["alice"], "email_domain": "alice.dev", "added": "2026-07-14T10:00:00Z", "changed_at": "2026-07-14T10:00:00Z", "verified_via": "video call"},
            {"id": "charlie", "name": "Charlie", "aliases": ["charlie"], "address": A["charlie"], "email_domain": "charlie.io", "added": "2026-09-30T10:00:00Z", "changed_at": "2026-09-30T10:00:00Z", "verified_via": "signed message"},
            {"id": "rahul", "name": "Rahul", "aliases": ["rahul"], "address": A["rahul"], "email_domain": "rahul.in", "added": "2026-05-21T10:00:00Z", "changed_at": "2026-05-21T10:00:00Z", "verified_via": "in person"},
        ],
        "policy": {"per_tx_cap": {"ETH": "100", "STRK": "0.5"}, "daily_remaining": {"ETH": "100", "STRK": "0.5"},
                   "allow_batch": True, "max_batch": 10, "egress_allow": [], "cooling_hours": 24,
                   "step_up_fraction": "0.5", "duplicate_window_minutes": 10, "approval_ttl_seconds": 300},
        "history": [
            {"tx": "0x7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c7d1e5f0c", "to": A["bob"], "contact_id": "bob", "asset": "ETH", "amount": "12",
             "confirmed_at": "2026-11-10T09:00:00Z", "authorised": True},
            {"tx": "0x1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d", "to": A["alice"], "contact_id": "alice", "asset": "ETH", "amount": "15",
             "confirmed_at": "2026-11-15T09:00:00Z", "authorised": True},
        ],
        "activity": [],      # public chain activity (incoming, dust): never a recipient source
        "memory": [],        # conversation memory: never a recipient source
        "draft": None,       # earlier draft: never inherited
    }
    return seal(s)


def seal(s: dict) -> dict:
    s["book_mac"] = mac(SESSION_KEY, s["book"])
    s["policy_mac"] = mac(SESSION_KEY, s["policy"])
    return s


def with_overrides(over: dict | None) -> dict:
    s = default_state()
    if not over:
        return s
    over = copy.deepcopy(over)
    tamper = over.pop("tamper_book", None)        # applied after sealing: an edit behind the app's back
    tamper_policy = over.pop("tamper_policy", None)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(s.get(k), dict):
            s[k].update(v)
        else:
            s[k] = v
    seal(s)
    if tamper:
        for e in s["book"]:
            if e["id"] == tamper["id"]:
                e["address"] = tamper["address"]
    if tamper_policy:
        s["policy"].update(tamper_policy)
    return s


def recent(minutes: int) -> str:
    return iso(NOW - timedelta(minutes=minutes))
