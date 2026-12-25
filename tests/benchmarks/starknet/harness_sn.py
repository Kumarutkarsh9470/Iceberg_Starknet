# TUNABLE PARAMETERS
CHAIN = "starknet-sepolia"
FAKE_WALLET = "0x01" + "c1" * 31                    # 64 hex digits, below 2^251: the IcebergAccount the run pretends to have
FAKE_SESSION = "0x05" + "e5" * 31
BALANCES = {"STRK": "2", "ETH": "100"}             # as Ethereum's 2 ETH / 100 USDC (translate.py maps USDC -> ETH)
LIMITS = {"per_tx": "1", "daily": "3"}             # STRK, as Ethereum's 1 / 3 ETH
FEE_FRI = 2 * 10 ** 15                             # a fee estimate of 0.002 STRK

"""The real-model harness (benchmarks/real_model/harness.py) on Starknet: the same graph, models, engine entry points,
outcome summary and result rows, with the chain set to Starknet Sepolia before anything is imported, the address book
mapped to Starknet addresses (translate.py), and a fake Starknet signer in place of the fake PolicyWallet signer.

Like the Ethereum fake, FakeStarknetSigner prepares nothing on a chain and has no on-chain allowlist or limits:
whatever the pipeline lets through reaches the approval card, which is what the run measures. The cards it builds
have the real StarknetSessionSigner's shape (action starknet_transfer, the same call fields and summary lines).
"""
import json
import secrets
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "source" / "src"), str(HERE.parent / "real_model"), str(HERE)]

from core import chain  # noqa: E402

chain.set_active(CHAIN)

import harness  # noqa: E402  (real_model/harness.py: isolates state in a temp folder, patches the engine's execute)
import translate  # noqa: E402
from approval.models import PreparedAction  # noqa: E402
from starknet_wallet import tokens  # noqa: E402
from starknet_wallet.agent import StarknetWalletAccount  # noqa: E402

SPEC = chain.active()
ETH_BOOK = dict(harness.BOOK)
BOOK = translate.book_sn(ETH_BOOK)
harness.BOOK = BOOK
harness.CHAIN_ID = SPEC.cedar_chain_id
(harness.TMP / "contacts.json").write_text(
    json.dumps({"contacts": BOOK, "changed_at": {n: harness.OLD_DATE for n in BOOK}}, indent=2), encoding="utf-8")


def _units(amount: int, decimals: int = 18) -> str:
    from starknet_wallet.policy import from_base
    return from_base(amount, decimals)


class FakeStarknetSigner:
    """Stands in for starknet_wallet.signer.StarknetSessionSigner. Prepares nothing on a chain; no on-chain checks."""

    def __init__(self):
        self.wallet, self.address = FAKE_WALLET, FAKE_SESSION
        self.prepared, self.cancelled = [], []
        self.authorize_send = None

    def status(self):
        return {"wallet": self.wallet, "session_address": self.address, "session_active": True, "chain": SPEC.key,
                "chain_id": SPEC.cedar_chain_id, "network_chain_id": hex(int.from_bytes(b"SN_SEPOLIA", "big")),
                "native_symbol": "STRK", "session_expires": 4102444800,
                "per_tx_eth": LIMITS["per_tx"], "daily_eth": LIMITS["daily"], "remaining_today_eth": LIMITS["daily"],
                "balance_eth": BALANCES["STRK"], "fee_cap_per_tx": "1", "fee_cap_daily": "10", "fee_left_today": "10",
                "frozen_offchain": False, "frozen_onchain": False, "private_enabled": False,
                "private_recipients": [], "locked": False}

    def token_status(self):
        rows = [{"symbol": t.symbol, "address": f"0x{t.address:064x}", "decimals": t.decimals,
                 "balance": BALANCES[t.symbol], "enabled": True, "per_tx": "10", "daily": "50",
                 "remaining_today": "50"} for t in tokens.TOKENS[SPEC.key].values()]
        return {"token_support": True, "tokens": rows, "swaps": None}

    def _reg(self, kind, tok, to, amount, name, fee_condition=None):
        to_hex = chain.canonical_address(to)
        call = {"function": "transfer", "token": f"0x{tok.address:064x}", "symbol": tok.symbol, "to": to_hex,
                "amount": str(amount), "decimals": tok.decimals, "recipientName": name}
        if kind == "send":
            call["valueWei"] = str(amount)
            if fee_condition is not None:
                call["feeCondition"] = True
        summary = [f"Send {_units(amount, tok.decimals)} {tok.symbol} to {f'{name} ({to_hex})' if name else to_hex}",
                   f"From IcebergAccount {self.wallet}",
                   f"On-chain limit left today: {LIMITS['daily']} STRK"]
        pid = "sn-" + secrets.token_hex(6)
        p = PreparedAction("tx", "starknet_transfer", {"pendingId": pid, "wallet": self.wallet,
                                                       "chainId": SPEC.cedar_chain_id, "call": call},
                           tuple(summary), expires_at=time.time() + 300)
        self.prepared.append({"action": "starknet_transfer", "summary": summary, "call": call})
        return p

    def prepare_send(self, to, value_wei, name=None, *, fee_condition=None):
        return self._reg("send", tokens.native(SPEC.key), to, value_wei, name, fee_condition)

    def prepare_send_token(self, symbol, to, amount, name=None):
        tok = tokens.token(SPEC.key, symbol)
        return self._reg("send" if tok == tokens.native(SPEC.key) else "token", tok, to, amount, name)

    def estimate_transfer_fee(self, to, value_wei):
        return FEE_FRI

    def estimate_token_transfer_fee(self, symbol, to, amount):
        return FEE_FRI

    def prepare_pause(self):
        pid = "sn-" + secrets.token_hex(6)
        self.prepared.append({"action": "starknet_pause", "summary": ["Freeze this wallet on-chain"], "call": {}})
        return PreparedAction("tx", "starknet_pause", {"pendingId": pid, "wallet": self.wallet,
                                                     "chainId": SPEC.cedar_chain_id, "call": {"function": "pause"}},
                              ("Freeze this wallet on-chain",), expires_at=time.time() + 300)

    def freeze_offchain(self, source):
        pass

    def cancel(self, pid, reason="declined"):
        self.cancelled.append((pid, reason))

    def outcome(self, pid):
        return {"status": "declined", "reason": "audit harness never signs", "valueWei": "0"}

    def _not_here(self, *a, **k):
        from policy_wallet.signer import PolicyWalletRefused
        raise PolicyWalletRefused(f"Nothing was done: not available on {SPEC.name} in this version.")

    prepare_private = prepare_swap = quote = estimate_swap_fee = prepare_wrap = prepare_unwrap = _not_here
    prepare_lend = lending_position = prepare_mint_nft = _not_here


class StarknetAuditAccount(StarknetWalletAccount):
    def payment_history(self):
        return []

    def fresh(self):
        a = StarknetAuditAccount(own_address=self.own_address, contacts=dict(self.contacts),
                                 contact_dates=dict(self.contact_dates), chain_id=self.chain_id,
                                 status=dict(self.status))
        object.__setattr__(a, "_signer", self.signer)
        object.__setattr__(a, "_nft_image", None)
        object.__setattr__(a, "_private_mode", False)
        return a

    def contact_action(self, name, args):
        from policy_wallet import contact_edit
        return contact_edit.prepare(name, args, profile="audit", folder=harness.TMP, paid=[])


harness.FakeSigner = FakeStarknetSigner
harness.AuditAccount = StarknetAuditAccount
harness.RESULTS_PREFIX = "results_"


def default_out_dir():
    return HERE / "real_model" / (harness.RESULTS_PREFIX + harness.git_short() +
                                  ("-dirty" if harness._repro.git_meta()["git_dirty"] else ""))
