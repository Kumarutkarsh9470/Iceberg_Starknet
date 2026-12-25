"""The Starknet wallet as the executor's wallet: PolicyWalletAccount over StarknetSessionSigner.

Payments in the native asset (send_transaction), token payments (prepare_send_token), balances, fee estimates, the
wallet's limits and the freeze work as on Ethereum: the signer prepares, the user approves. What this version does not
offer on Starknet is refused here before anything is prepared; security.capabilities refuses those tools earlier,
from the chain's capabilities (core.chain).
"""
from __future__ import annotations

from dataclasses import dataclass

from core import chain
from core.tool_specs import LENDING_ACTIONS
from policy_wallet import assets
from policy_wallet.agent import PolicyWalletAccount, _number

from . import tokens
from .policy import from_base

_NOT_HERE = {"private_send": "private payments are", "get_swap_quote": "swaps are", "estimate_swap_fee": "swaps are",
             "prepare_swap": "swaps are", "prepare_wrap_eth": "wrapping is", "prepare_unwrap_weth": "wrapping is",
             "get_lending_position": "lending is", "prepare_mint_nft": "NFT mints are",
             **{fn: "lending is" for fn in LENDING_ACTIONS}}


@dataclass
class StarknetWalletAccount(PolicyWalletAccount):
    """own_address = the IcebergAccount contract: it holds the funds and is the transactions' sender."""

    def native_asset(self) -> tuple[str, int]:
        t = tokens.native(chain.active().key)
        return t.symbol, t.decimals

    def _refuse_here(self, name: str):
        raise ValueError(f"Nothing was done: {_NOT_HERE[name]} not available on {chain.active().name} in this version.")

    def action(self, name: str, args: dict):
        if name == "get_wallet_limits":
            s, sym = self.signer.status(), self.native_asset()[0]
            parts = [f"{s['per_tx_eth']} {sym} per payment", f"{s['daily_eth']} {sym} per day",
                     f"{s['remaining_today_eth']} {sym} left today",
                     "FROZEN" if s["frozen_offchain"] or s["frozen_onchain"] else "not frozen"]
            return "Wallet limits: " + "; ".join(parts)
        if name in _NOT_HERE:
            self._refuse_here(name)
        return super().action(name, args)        # freeze_wallet; anything else is refused there

    def _decimals(self, symbol: str) -> int:
        try:
            return tokens.token(chain.active().key, symbol).decimals
        except ValueError as e:
            raise ValueError(f"Nothing was done: {e}.") from None

    def lend_amount(self, asset, amount):
        self._refuse_here("prepare_supply")

    def asset_action(self, name: str, args: dict):
        if name in _NOT_HERE:
            self._refuse_here(name)
        if name == "prepare_send_token":
            # The native asset is a plain payment (send_transaction), as ETH is on Ethereum: the executor reviews a
            # token send only for a token, so the wallet refuses the native asset here.
            native, symbol = self.native_asset()[0], str(args["asset"]).strip().upper()
            if symbol == native:
                raise ValueError(f"Nothing was sent: {native} is this network's own asset, not a token. Ask for it as a "
                                 f"plain payment, e.g. 'send 5 {native} to bob'.")
            return super().asset_action(name, args)
        if name == "get_token_balance":
            return super().asset_action(name, args)
        if name == "estimate_token_transfer_fee":
            symbol = str(args["asset"]).strip().upper()
            units = assets.to_units(_number(args["amount"], symbol), self._decimals(symbol))
            fee = self.signer.estimate_token_transfer_fee(symbol, str(args["to"]), units)
            return f"{from_base(fee)} {self.native_asset()[0]}"
        raise ValueError("I couldn't prepare this request correctly, so nothing was done. Try again, or rephrase it.")
