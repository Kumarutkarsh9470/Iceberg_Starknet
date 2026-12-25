"""The session signer for an IcebergAccount on Starknet (single process, same two phases as the Ethereum signer).

  prepare_send / prepare_send_token / prepare_pause
        while the agent graph runs: checks the PAUSED switch, this signer's own limits and the account's on-chain
        rules (pause, session key and expiry, allowlist, per-token limits, fee caps, balance), asks the node to
        simulate the exact calls, builds the version 3 invoke (nonce, calldata, resource bounds) and keeps it as a
        PENDING entry. Returns a PreparedAction; no key is involved.
  approve_and_send(pendingId, digest, password)
        the only place the key is decrypted: checks the entry is the one the human saw (digest), unexpired,
        unused, under the same policy, and passes the owner's Cedar rules again; recomputes the transaction hash
        from the shown fields, decodes the calldata and requires it to be exactly the approved calls; signs
        [public_key, r, s], broadcasts, drops the key, then waits (bounded) for the receipt.
  reconcile()
        settles broadcasts whose outcome is still open.

Chain-independent bookkeeping (audit hash chain, daily spend record, approval window, cancel, freeze, settle
hooks, policy and Cedar re-checks) is policy_wallet.signer.SignerCore, shared with the Ethereum signer.

Differences from Ethereum that matter for safety:
  - The account pays its own fees, in STRK, and counts each transaction's whole fee bound against its fee caps in
    __validate__ (kept even when execution reverts). The bound is shown on the card and must fit under the caps.
  - The signature is over the transaction hash, which covers account, nonce, calldata, resource bounds, tip and
    chain id. The signer recomputes it from those fields at approval time; nothing else is signed.
  - The fee estimate skips __validate__ (it needs a signature, and the key stays locked until approval), so the
    L2 gas bound adds tx.VALIDATE_L2_GAS for it.
"""
from __future__ import annotations

# TUNABLE PARAMETERS
MAX_FEE_SHARE_OF_CAP_PCT = 100     # a prepared transaction's fee bound may use at most this % of the per-tx fee cap

import json
import secrets
import time

import at_rest
from approval.models import PreparedAction, digest
from core import chain
from policy_wallet import phone_unlock
from policy_wallet.config import Paths, RECEIPT_WAIT_POLL_S, RECEIPT_WAIT_S, UNKNOWN_RELEASE_S, ensure_home
from policy_wallet.keystore import Keystore, KeystoreError, decrypt_key
from policy_wallet.signer import (_chain_error, LOCKOUT_AFTER_FAILS, LOCKOUT_S, MAX_NAME_CHARS, MAX_PENDING, NONCE_MEMORY_S,
                                  PASSWORD_ATTEMPTS, PENDING_TTL_S, POLICY_VERSION_HEX, FeeCondition,
                                  PolicyWalletRefused, Result, SignerCore, SignerError, _FROZEN_LOCAL, _FROZEN_ONCHAIN,
                                  _next_nonce, _NOT_MINED_YET, _Pending)
from policy_wallet.signer_policy import PolicyFileError
from starknet_py.net.signer.key_pair import KeyPair

from . import calls as C
from . import tokens
from .policy import StarknetSignerPolicy, from_base
from .rpc import StarknetRpc, StarknetRpcError, revert_reason
from . import tx as T

FINAL = ("ACCEPTED_ON_L2", "ACCEPTED_ON_L1")
# What the account's and the token's errors mean, for refusals at prepare time and failures after a broadcast.
_REFUSALS = {
    "Iceberg: recipient not allowed": "that address is not on this wallet's allow-list. The owner can add it on the owner page.",
    "Iceberg: token not allowed": "this token is not enabled for this wallet.",
    "Iceberg: per-tx limit": "the amount is over this wallet's per-payment limit for this token.",
    "Iceberg: daily limit": "the amount is over what this wallet can still send of this token today.",
    "Iceberg: session expired": "this wallet's session has expired. The owner can renew it on the owner page.",
    "Iceberg: no session": "this wallet has no session key. The owner sets one on the owner page.",
    "Iceberg: paused": "this wallet is frozen. Only the owner can unfreeze it.",
    "Iceberg: bad signature": "this app's session key is not the one set on the account.",
    "Iceberg: fee per-tx cap": "the network fee bound is over this wallet's per-transaction fee cap.",
    "Iceberg: fee daily cap": "the network fee bound is over what this wallet may still spend on fees today.",
    "Iceberg: transfer failed": "the token refused the transfer.",
    "ERC20: insufficient balance": "the wallet does not hold enough for this payment and its fee.",
    "u256_sub Overflow": "the wallet does not hold enough for this payment and its fee.",
}


def _meaning(reason: str | None) -> str | None:
    return _REFUSALS.get(reason or "")


def _hex64(v: int) -> str:
    return f"0x{v:064x}"


class StarknetSessionSigner(SignerCore):
    def __init__(self, rpc: StarknetRpc):
        ensure_home()
        self.rpc = rpc
        self.spec = chain.active()
        if not self.spec.is_starknet:
            raise SignerError("the Starknet signer runs only with a Starknet chain active")
        try:
            self.keystore = Keystore.load(Paths.keystore)
            self.public_key = int(self.keystore.address, 16)
        except (KeystoreError, OSError, ValueError, KeyError) as e:
            raise SignerError(f"This wallet has no readable session key ({Paths.keystore}). "
                              "Create a new wallet, or copy the whole wallet folder again.") from e
        self.address = _hex64(self.public_key)      # the session key, as the card shows it
        try:
            self.policy = StarknetSignerPolicy.load(Paths.policy)
        except PolicyFileError as e:
            raise SignerError(f"This wallet's signer policy cannot be read: {e}") from None
        if self.policy.chain != self.spec.key:
            raise SignerError(f"this wallet is for {self.policy.chain}, the app runs on {self.spec.key}")
        try:
            self.wallet = chain.canonical_address(json.loads(at_rest.read_text(Paths.wallet))["address"])
        except (OSError, ValueError, KeyError, TypeError, chain.ChainError):
            raise SignerError("This wallet has no account contract yet: deploy one on the owner page, or record an "
                              "existing one.") from None
        try:
            rpc_chain = rpc.chain_id()
        except StarknetRpcError as e:
            raise SignerError(str(e)) from None
        if rpc_chain != self.policy.chain_id:
            raise SignerError("the RPC is on another Starknet network than this wallet")
        self.native = tokens.native(self.spec.key)
        self.init_core()

    def _rules_chain_id(self, entry: "_Pending") -> int:
        """Cedar knows a Starknet network by its 8-byte id (core.chain cedar_chain_id); the transaction carries the
        full chain id. Any other id becomes -1, which the rules refuse."""
        return self.spec.cedar_chain_id if entry.tx["chainId"] == self.policy.chain_id else -1

    # ---- policy version (what an approval is bound to) ----
    def policy_version(self) -> str:
        import hashlib
        rules = getattr(self, "rules_version", None)
        body = {"signer": self.policy.to_json(), "wallet": self.wallet, "rules": rules() if rules is not None else None}
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()[:POLICY_VERSION_HEX]

    def _reload_config(self, entry: _Pending) -> str | None:
        try:
            policy = StarknetSignerPolicy.load(Paths.policy)
        except (PolicyFileError, OSError, ValueError) as e:
            return f"the signer policy cannot be read ({e})"
        if policy.chain_id != entry.tx["chainId"]:
            return "the signer policy is now for another network than this payment"
        try:
            wallet = chain.canonical_address(json.loads(at_rest.read_text(Paths.wallet))["address"])
        except (OSError, ValueError, KeyError, TypeError, chain.ChainError):
            return "the wallet's account address cannot be read"
        if wallet != self.wallet:
            return "the wallet's account address changed after this payment was prepared"
        self.policy = policy
        return None

    # ---- on-chain reads ----
    @property
    def _account(self) -> int:
        return int(self.wallet, 16)

    def frozen(self) -> str | None:
        if Paths.paused.exists():
            return _FROZEN_LOCAL
        (paused,), = self.rpc.views((self._account, "is_paused"))
        return _FROZEN_ONCHAIN if paused else None

    def _session_problem(self, session: list[int]) -> str | None:
        key, expiry = session
        if key != self.public_key:
            return ("Nothing was sent: this app's session key is no longer the account's active key (it may have been "
                    "revoked). Set up the session key again on the owner page.")
        if int(time.time()) >= expiry:
            return "Nothing was sent: this wallet's session key has expired on-chain. Renew it on the owner page."
        return None

    def status(self) -> dict:
        """Public information only. Keys ending in _eth hold amounts of the chain's native asset (here STRK), so the
        engine and the UI read one shape for every chain; `native_symbol` names it."""
        a, t = self._account, self.native.address
        (balance_lo, balance_hi), session, (paused,), (per_lo, per_hi, day_lo, day_hi), (rem_lo, rem_hi), \
            (fee_tx, fee_day), (fee_spent,) = self.rpc.views(
                (t, "balance_of", a), (a, "get_session"), (a, "is_paused"), (a, "get_token_limits", t),
                (a, "token_remaining_today", t), (a, "get_fee_limits"), (a, "get_fee_spent_today"))
        key, expiry = session
        return {
            "wallet": self.wallet, "session_address": self.address, "session_active": key == self.public_key,
            # chain_id: the engine-wide id (Cedar, the access layer); network_chain_id: Starknet's own chain id
            "chain": self.spec.key, "chain_id": self.spec.cedar_chain_id, "network_chain_id": hex(self.policy.chain_id),
            "native_symbol": self.native.symbol,
            "session_expires": expiry,
            "per_tx_eth": from_base(per_lo + (per_hi << 128)), "daily_eth": from_base(day_lo + (day_hi << 128)),
            "remaining_today_eth": from_base(rem_lo + (rem_hi << 128)),
            "balance_eth": from_base(balance_lo + (balance_hi << 128)),
            "fee_cap_per_tx": from_base(fee_tx), "fee_cap_daily": from_base(fee_day),
            "fee_left_today": from_base(max(0, fee_day - fee_spent)),
            "frozen_offchain": Paths.paused.exists(), "frozen_onchain": bool(paused),
            "private_enabled": False, "private_recipients": [],
            "locked": self._locked_until > time.time(),
        }

    def token_status(self) -> dict:
        """Balance and per-token session limits of every token this network knows, in ONE HTTP request."""
        a = self._account
        toks = list(tokens.TOKENS.get(self.spec.key, {}).values())
        reads = []
        for tok in toks:
            reads += [(tok.address, "balance_of", a), (a, "get_token_limits", tok.address),
                      (a, "token_remaining_today", tok.address)]
        out = self.rpc.views(*reads)
        rows = []
        for i, tok in enumerate(toks):
            (b_lo, b_hi), (p_lo, p_hi, d_lo, d_hi), (r_lo, r_hi) = out[3 * i:3 * i + 3]
            per, day = p_lo + (p_hi << 128), d_lo + (d_hi << 128)
            rows.append({"symbol": tok.symbol, "address": _hex64(tok.address), "decimals": tok.decimals,
                         "balance": from_base(b_lo + (b_hi << 128), tok.decimals), "enabled": per > 0,
                         "per_tx": from_base(per, tok.decimals), "daily": from_base(day, tok.decimals),
                         "remaining_today": from_base(r_lo + (r_hi << 128), tok.decimals)})
        return {"token_support": True, "tokens": rows, "swaps": None}

    # ---- phase 1: prepare ----
    def _recipient(self, to: str) -> int:
        try:
            return int(chain.canonical_address(to), 16)
        except chain.ChainError:
            raise PolicyWalletRefused("Nothing was sent: a payment needs a Starknet recipient address.") from None

    def _checks(self, now: float, token: tokens.Token | None, to: int | None, allow_frozen: bool = False) -> dict:
        """Pending / freeze / session / allowlist / limit / fee-cap reads, ONE HTTP request."""
        self._drop_expired(now)
        self.reconcile()
        if sum(e.result is None for e in self._pending.values()) >= MAX_PENDING:
            raise PolicyWalletRefused(f"Nothing was sent: {MAX_PENDING} payments are already waiting for your "
                                      "approval. Approve or decline them first.")
        if not allow_frozen and Paths.paused.exists():
            raise PolicyWalletRefused(_FROZEN_LOCAL)
        if not allow_frozen:
            ok, why = self.policy.check_expiry(int(now))
            if not ok:
                raise PolicyWalletRefused(why)
        a = self._account
        reads = [(a, "is_paused"), (a, "get_session"), (a, "get_fee_limits"), (a, "get_fee_spent_today"),
                 (self.native.address, "balance_of", a)]
        if token is not None:
            reads += [(a, "is_allowed_recipient", to), (a, "get_token_limits", token.address),
                      (a, "token_remaining_today", token.address), (token.address, "balance_of", a)]
        out = self.rpc.views(*reads)
        (paused,), session, (fee_tx, fee_day), (fee_spent,), (n_lo, n_hi) = out[:5]
        if not allow_frozen and paused:
            raise PolicyWalletRefused(_FROZEN_ONCHAIN)
        if (why := self._session_problem(session)):
            raise PolicyWalletRefused(why)
        got = {"paused": bool(paused), "fee_tx": fee_tx, "fee_left": max(0, fee_day - fee_spent),
               "native_balance": n_lo + (n_hi << 128)}
        if token is not None:
            (allowed,), (p_lo, p_hi, _, _), (r_lo, r_hi), (b_lo, b_hi) = out[5:]
            got.update(allowed=bool(allowed), per_tx=p_lo + (p_hi << 128), remaining=r_lo + (r_hi << 128),
                       balance=b_lo + (b_hi << 128))
        return got

    def _estimate(self, calldata: list[int], nonce: int, what: str) -> T.Bounds:
        zero = T.Bounds((0, 0), (0, 0), (0, 0))
        try:
            # __execute__ re-checks the signature's length and its first element (the session key); r and s are
            # checked only in __validate__, which this estimate skips, so they are placeholders here.
            placeholder = [self.public_key, 0, 0]
            est = self.rpc.estimate_invoke(T.broadcast_json(self._account, nonce, calldata, zero, placeholder,
                                                            query=True), skip_validate=True)
            return T.bounds_from_estimate(est, validated=False)
        except StarknetRpcError as e:
            if e.transport or e.unreached:
                raise PolicyWalletRefused("Nothing was sent: the network could not be reached. Try again in a moment.",
                                          detail=str(e)) from None
            why = _meaning(e.revert) or f"the network rejected a test run of {what}."
            raise PolicyWalletRefused(f"Nothing was sent: {why}", detail=str(e.revert or e)) from None
        except T.TxError as e:
            raise PolicyWalletRefused(f"Nothing was sent: {e}.") from None

    def _fee_fits(self, bounds: T.Bounds, got: dict, spend_native: int) -> None:
        fee = bounds.max_fee()
        if fee > got["fee_tx"] * MAX_FEE_SHARE_OF_CAP_PCT // 100:
            raise PolicyWalletRefused(f"Nothing was sent: the network fee bound ({from_base(fee)} {self.native.symbol}) is "
                                      f"over this wallet's per-transaction fee cap ({from_base(got['fee_tx'])} "
                                      f"{self.native.symbol}). Fees are high right now; try later, or the owner can "
                                      "raise the cap.")
        if fee > got["fee_left"]:
            raise PolicyWalletRefused(f"Nothing was sent: the network fee bound ({from_base(fee)} {self.native.symbol}) is "
                                      f"over what this wallet may still spend on fees today "
                                      f"({from_base(got['fee_left'])} {self.native.symbol}).")
        if got["native_balance"] < spend_native + fee:
            raise PolicyWalletRefused(f"Nothing was sent: the wallet holds {from_base(got['native_balance'])} "
                                      f"{self.native.symbol}, not enough for this payment and its fee bound "
                                      f"({from_base(fee)} {self.native.symbol}).")

    def _next(self, now: float) -> int:
        """The node's nonce, raised past nonces this signer broadcast recently; refused while an "unknown" broadcast
        may still use it (before the approval card and the password)."""
        try:
            nonce = _next_nonce(self.rpc.nonce(self._account), self._pending, now)
        except StarknetRpcError as e:
            raise PolicyWalletRefused("Nothing was sent: the network could not be reached. Try again in a moment.",
                                      detail=str(e)) from None
        if (why := self._nonce_held(nonce, now)):
            raise PolicyWalletRefused(why)
        return nonce

    def estimate_transfer_fee(self, to: str, value_wei: int) -> int:
        """Read-only maximum fee (the bound the account would count) for the native transfer prepare_send builds."""
        return self._estimate_transfer(self.native, to, value_wei)

    def estimate_token_transfer_fee(self, symbol: str, to: str, amount: int) -> int:
        try:
            tok = tokens.token(self.spec.key, symbol)
        except ValueError as e:
            raise PolicyWalletRefused(f"I couldn't estimate the network fee: {e}") from None
        return self._estimate_transfer(tok, to, amount)

    def _estimate_transfer(self, tok: tokens.Token, to: str, amount: int) -> int:
        if type(amount) is not int or not 0 < amount < 2 ** 128:
            raise PolicyWalletRefused("I couldn't estimate the network fee: it needs a recipient address and an amount "
                                      "above zero.")
        recipient = self._recipient(to)
        data = C.execute_calldata([C.transfer(tok.address, recipient, amount)])
        try:
            bounds = self._estimate(data, self._next(time.time()), f"this {tok.symbol} payment")
        except PolicyWalletRefused as e:
            raise PolicyWalletRefused(str(e).replace("Nothing was sent: ", "I couldn't estimate the network fee: ", 1),
                                      detail=e.detail) from None
        return bounds.max_fee()

    def prepare_send(self, to: str, value_wei: int, name: str | None = None, *,
                     fee_condition: FeeCondition | None = None) -> PreparedAction:
        """A payment in the chain's native asset (STRK): an ERC-20 transfer from the account, signed by the session
        key. `name` is display only; who may be paid is the account's on-chain allowlist."""
        if type(value_wei) is not int or value_wei <= 0:
            raise PolicyWalletRefused("Nothing was sent: a payment needs a recipient address and an amount above zero.")
        return self._prepare_transfer("send", self.native, to, value_wei, name, fee_condition)

    def prepare_send_token(self, symbol: str, to: str, amount: int, name: str | None = None) -> PreparedAction:
        try:
            tok = tokens.token(self.spec.key, symbol)
        except ValueError as e:
            raise PolicyWalletRefused(f"Nothing was sent: {e}") from None
        if type(amount) is not int or not 0 < amount < 2 ** 128:
            raise PolicyWalletRefused("Nothing was sent: a payment needs a recipient address and an amount above zero.")
        if tok == self.native:      # the same transfer and the same limits as a plain send
            return self._prepare_transfer("send", tok, to, amount, name, None)
        return self._prepare_transfer("token", tok, to, amount, name, None)

    def _prepare_transfer(self, kind: str, tok: tokens.Token, to: str, amount: int, name: str | None,
                          fee_condition: FeeCondition | None) -> PreparedAction:
        recipient = self._recipient(to)
        to_hex = _hex64(recipient)
        name = name if isinstance(name, str) and name.isprintable() and 0 < len(name) <= MAX_NAME_CHARS else None
        call = C.transfer(tok.address, recipient, amount)
        now = time.time()
        with self.lock:
            try:
                got = self._checks(now, tok, recipient)
                if kind == "send":
                    ok, why = self.policy.check_send(amount, self.policy.chain_id, self.spent_today())
                    if not ok:
                        raise PolicyWalletRefused(why)
                if got["per_tx"] == 0:
                    raise PolicyWalletRefused(f"Nothing was sent: {tok.symbol} is not enabled for this wallet.")
                if not got["allowed"]:
                    raise PolicyWalletRefused(f"Nothing was sent: {to_hex} is not on this wallet's allow-list. The owner "
                                              "can add it on the owner page.")
                if amount > got["per_tx"]:
                    raise PolicyWalletRefused(f"Nothing was sent: this is over the wallet's on-chain per-payment limit "
                                              f"for {tok.symbol} ({from_base(got['per_tx'], tok.decimals)}).")
                if amount > got["remaining"]:
                    raise PolicyWalletRefused(f"Nothing was sent: this is over the wallet's on-chain daily limit "
                                              f"({from_base(got['remaining'], tok.decimals)} {tok.symbol} left today).")
                if got["balance"] < amount:
                    raise PolicyWalletRefused(f"Nothing was sent: the wallet holds "
                                              f"{from_base(got['balance'], tok.decimals)} {tok.symbol}.")
                nonce = self._next(now)
                data = C.execute_calldata([call])
                bounds = self._estimate(data, nonce, f"this {tok.symbol} payment")
                self._fee_fits(bounds, got, amount if tok == self.native else 0)
            except StarknetRpcError as e:
                raise _chain_error(e) from None
            except PolicyWalletRefused as e:
                self.audit("rejected", kind=kind, to=to_hex, reason=str(e), detail=e.detail)
                raise
            call_json = {"function": "transfer", "token": _hex64(tok.address), "symbol": tok.symbol, "to": to_hex,
                         "amount": str(amount), "decimals": tok.decimals, "recipientName": name}
            if kind == "send":
                call_json["valueWei"] = str(amount)
            extra_lines = []
            if fee_condition is not None:
                reviewed = bounds.max_fee()
                if fee_condition.changed(reviewed):
                    raise PolicyWalletRefused(f"Nothing was sent: the network fee changed since you asked. "
                                              f"{fee_condition.readback(reviewed, self.native.symbol)} Send the request again.")
                call_json["feeCondition"] = {
                    "primaryRecipient": fee_condition.to, "primaryValueWei": str(fee_condition.value_wei),
                    "thresholdWei": str(fee_condition.limit_wei), "quotedWei": str(reviewed),
                    "operator": fee_condition.operator, "comparisonResult": fee_condition.expected}
                extra_lines = [fee_condition.readback(reviewed, self.native.symbol),
                               "This payment was selected by the fee comparison."]
            shown = f"{from_base(amount, tok.decimals)} {tok.symbol}"
            return self._register(
                kind, [call], nonce, bounds, "starknet_transfer",
                [f"Send {shown} to {f'{name} ({to_hex})' if name else to_hex}",
                 f"From IcebergAccount {self.wallet}",
                 f"On-chain limit left today: {from_base(got['remaining'], tok.decimals)} {tok.symbol}", *extra_lines],
                call_json, now, amount if kind == "send" else 0, to_hex, fee_condition)

    def prepare_pause(self) -> PreparedAction | None:
        """The on-chain pause() through the session key (a call the account allows it), for approval. None if
        the account is already paused."""
        now = time.time()
        with self.lock:
            try:
                got = self._checks(now, None, None, allow_frozen=True)
                if got["paused"]:
                    return None
                nonce = self._next(now)
                call = C.pause(self._account)
                data = C.execute_calldata([call])
                bounds = self._estimate(data, nonce, "the freeze")
                self._fee_fits(bounds, got, 0)
            except StarknetRpcError as e:
                raise _chain_error(e) from None
            return self._register(
                "pause", [call], nonce, bounds, "starknet_pause",
                ["Freeze the IcebergAccount ON-CHAIN (pause): stops even a stolen session key",
                 "Already frozen in this app (PAUSED switch). Only the OWNER can unfreeze.",
                 f"Account {self.wallet}"],
                {"function": "pause"}, now)

    def _register(self, kind: str, calls: list[C.Call], nonce: int, bounds: T.Bounds, action: str,
                  summary: list[str], call_json: dict, now: float, value: int = 0, to: str | None = None,
                  fee_condition: FeeCondition | None = None) -> PreparedAction:
        pid = "sn-" + secrets.token_hex(8)
        data = C.execute_calldata(calls)
        h = T.tx_hash(self._account, nonce, data, bounds, self.policy.chain_id)
        version = self.policy_version()
        payload = {
            "pendingId": pid, "wallet": self.wallet, "sessionKey": self.address, "chain": self.spec.key,
            "chainId": hex(self.policy.chain_id), "nonce": nonce, "calldata": [hex(v) for v in data],
            "resourceBounds": bounds.to_json(), "tip": str(T.TIP), "maxFee": str(bounds.max_fee()),
            "txHash": _hex64(h), "call": call_json, "policyVersion": version,
        }
        summary = [*summary,
                   f"Max fee {from_base(bounds.max_fee())} {self.native.symbol} (paid by the account, counted against its "
                   "fee cap)",
                   f"{self.spec.name} · nonce {nonce} · tx hash {_hex64(h)}"]
        prepared = PreparedAction("tx", action, payload, tuple(summary), expires_at=now + PENDING_TTL_S)
        tx = {"chainId": self.policy.chain_id, "nonce": nonce, "calldata": data, "bounds": bounds}
        self._pending[pid] = _Pending(kind, tx, _hex64(h), tuple(calls), prepared, digest(prepared),
                                      now + PENDING_TTL_S, value, to, fee_condition=fee_condition,
                                      policy_version=version)
        self.audit("prepared", pendingId=pid, kind=kind, txHash=_hex64(h),
                   **({"to": to, "valueWei": str(value)} if kind == "send" else {}),
                   **({"to": to, "asset": call_json.get("symbol"), "amount": call_json.get("amount"),
                       "decimals": call_json.get("decimals")} if kind == "token" else {}))
        return prepared

    # ---- not on this chain ----
    def _not_here(self, what: str):
        raise PolicyWalletRefused(f"Nothing was done: {what} is not available on {self.spec.name}.")

    def prepare_private(self, *a, **k):
        self._not_here("private payments")

    def prepare_swap(self, *a, **k):
        self._not_here("swapping")

    def quote(self, *a, **k):
        self._not_here("swapping")

    def estimate_swap_fee(self, *a, **k):
        self._not_here("swapping")

    def prepare_wrap(self, *a, **k):
        self._not_here("wrapping")

    def prepare_unwrap(self, *a, **k):
        self._not_here("wrapping")

    def prepare_lend(self, *a, **k):
        self._not_here("lending")

    def lending_position(self, *a, **k):
        self._not_here("lending")

    def prepare_mint_nft(self, *a, **k):
        self._not_here("NFT minting")

    def receive_private(self, password: str, dry: bool = False) -> dict:
        return {"status": "no_vault"}

    # ---- phase 2: approve ----
    def outcome(self, pending_id: str) -> dict | None:
        with self.lock:
            entry = self._pending.get(pending_id)
            if entry is None or entry.result is None:
                return None
            return {**entry.result.to_json(), "kind": entry.kind, "valueWei": str(entry.value_wei),
                    "usdcUnits": "0", "approvedTxHash": entry.tx_hash}

    def _rebuild_and_check(self, entry: _Pending) -> tuple[list[int], int]:
        """The calldata and hash to sign, rebuilt from what the card showed, and required to be the approved calls."""
        p = entry.prepared.payload
        try:
            data = [int(v, 16) for v in p["calldata"]]
            rb = p["resourceBounds"]
            bounds = T.Bounds(*((int(rb[r]["max_amount"]), int(rb[r]["max_price_per_unit"])) for r in T.RESOURCES))
            nonce, chain_id, tip = int(p["nonce"]), int(p["chainId"], 16), int(p["tip"])
            account = int(p["wallet"], 16)
        except (KeyError, TypeError, ValueError):
            raise PolicyWalletRefused("signed transaction does not match the approved one") from None
        h = T.tx_hash(account, nonce, data, bounds, chain_id, tip)
        if not (_hex64(h) == entry.tx_hash == p["txHash"] and account == self._account
                and chain_id == self.policy.chain_id == entry.tx["chainId"] and nonce == entry.tx["nonce"]
                and bounds == entry.tx["bounds"] and tip == T.TIP and str(bounds.max_fee()) == p["maxFee"]
                and tuple(C.decode_execute(data)) == entry.expect):
            raise PolicyWalletRefused("signed transaction does not match the approved one")
        return data, h

    def approve_and_send(self, pending_id: str, approved_digest: str, password: str) -> Result:
        """The only place the key is decrypted. `password` is used once and not kept."""
        with self.lock:
            entry = self._pending.get(pending_id)
            if entry is None:
                return Result("rejected", "Nothing was sent: this payment is no longer waiting for approval.")
            if entry.result is not None:
                return entry.result
            now = time.time()
            if now >= entry.expires_at:
                return self._finish(pending_id, Result("rejected", "Nothing was sent: the approval window closed. "
                                                                   "Send the request again."))
            if entry.kind != "pause":
                ok, why = self.policy.check_expiry(int(now))
                if not ok:
                    return self._finish(pending_id, Result("rejected", why))
            if approved_digest != entry.digest or digest(entry.prepared) != entry.digest:
                return self._finish(pending_id, Result("rejected", "Nothing was sent: this is not the payment you were "
                                                                   "shown. Send the request again."))
            if self._locked_until > now:
                return Result("locked", f"too many wrong passwords: approvals are locked for "
                                        f"{int(self._locked_until - now) // 60 + 1} min")
            if not password:
                return self._finish(pending_id, Result("declined", "declined by the user"))
            if (why := self._reload_config(entry)):
                return self._finish(pending_id, Result("rejected", f"{why}; nothing was signed"))
            if entry.kind != "pause" and (why := self._policy_changed(entry)):
                return self._finish(pending_id, Result("rejected", why))
            phone_secret = phone_unlock.secret_for(self.address) if self.keystore.needs_phone else None
            if self.keystore.needs_phone and phone_secret is None:
                password = None
                return Result("locked", "the phone unlock has ended: unlock this wallet from your phone again")
            try:
                key = decrypt_key(self.keystore, password, phone_secret)
            except KeystoreError:
                entry.attempts += 1
                self._fails += 1
                self.audit("password_failed", pendingId=pending_id, attempt=entry.attempts)
                if self._fails >= LOCKOUT_AFTER_FAILS:
                    self._locked_until = now + LOCKOUT_S
                    self.audit("locked", seconds=LOCKOUT_S)
                if entry.attempts >= PASSWORD_ATTEMPTS:
                    return self._finish(pending_id, Result("declined", "too many wrong passwords; nothing was signed"))
                return Result("bad_password", f"wrong password ({PASSWORD_ATTEMPTS - entry.attempts} attempt(s) left)")
            finally:
                password = phone_secret = None
            self._fails = 0
            try:
                problem = None
                now = time.time()
                if now >= entry.expires_at:
                    problem = ("Nothing was sent: the approval window closed while the wallet was unlocking. Send the "
                               "request again.")
                elif entry.kind != "pause" and not (exp := self.policy.check_expiry(int(now)))[0]:
                    problem = exp[1]
                elif entry.kind != "pause" and (why := self.frozen()):
                    problem = f"{why} It was frozen while waiting for your approval."
                elif entry.kind == "send":
                    ok, why = self.policy.check_send(entry.value_wei, self.policy.chain_id, self.spent_today())
                    problem = None if ok else why
                if not problem:
                    self.reconcile()
                    problem = self._nonce_taken(pending_id, entry)
                if problem:
                    return self._finish(pending_id, Result("rejected", problem))
                if (condition := entry.fee_condition) is not None:
                    fresh = self.estimate_transfer_fee(condition.to, condition.value_wei)
                    if condition.changed(fresh):
                        return self._finish(pending_id, Result(
                            "rejected", f"{condition.readback(fresh, self.native.symbol)} The selected branch changed. "
                            "Run the request again to review the new payment."))
                if entry.kind != "pause" and (problem := self._final_authorization(entry)):
                    return self._finish(pending_id, Result("rejected", problem))
                data, h = self._rebuild_and_check(entry)
                private = int.from_bytes(key, "big")
                if KeyPair.from_private_key(private).public_key != self.public_key:
                    raise PolicyWalletRefused("this wallet's keystore does not hold its session key")
                signature = T.sign(h, private, self.public_key)
            except StarknetRpcError as e:
                if e.transport or e.unreached:
                    self.audit("rpc_unavailable", pendingId=pending_id, stage="checks")
                    return Result("retry", f"{e}; nothing was signed. Approve again to retry")
                return self._finish(pending_id, Result("rejected", f"{e}; nothing was sent"))
            except (PolicyWalletRefused, T.TxError, C.CallError) as e:
                return self._finish(pending_id, Result("rejected", str(e)))
            finally:
                key = private = None
            body = T.broadcast_json(self._account, entry.tx["nonce"], data, entry.tx["bounds"], signature)
            try:
                self.audit("submitting", pendingId=pending_id, kind=entry.kind, txHash=entry.tx_hash,
                           signedTx=entry.tx_hash, nonce=entry.tx["nonce"])
            except OSError as e:
                return self._finish(pending_id, Result("rejected", f"the audit log cannot be written "
                                                                   f"({type(e).__name__}); nothing was sent"))
            try:
                reply = self.rpc.add_invoke(body)
            except StarknetRpcError as e:
                if e.unreached:
                    self.audit("rpc_unavailable", pendingId=pending_id, stage="send", signedTx=entry.tx_hash)
                    return Result("retry", f"{e}; nothing was sent. Approve again to retry")
                if e.transport or e.code == 59:      # 59: DUPLICATE_TX, the node already has it
                    result = Result("unknown", "the transaction was signed and may have been broadcast, but the RPC "
                                               f"reply was lost ({e}). Check this hash before paying again",
                                    tx_hash=entry.tx_hash)
                else:
                    meaning = _meaning(e.revert)
                    return self._finish(pending_id, Result("rejected", "the network refused the transaction: "
                                                                       f"{meaning or e.revert or e}"))
            else:
                try:
                    same = int(reply, 16) == h
                except (TypeError, ValueError):
                    same = False
                result = (Result("sent", tx_hash=entry.tx_hash) if same else
                          Result("unknown", "the RPC did not return this transaction's hash. Check this hash before "
                                            "paying again", tx_hash=entry.tx_hash))
            entry.sent_at = time.time()
            self._finish(pending_id, result)
            self._sync_spend(pending_id, entry)
            if result.status == "sent":
                self._await_receipts(pending_id, entry)
            return entry.result

    # ---- after the broadcast ----
    def reconcile(self) -> list[str]:
        """Ask the node (ONE HTTP request) about every broadcast whose outcome is still open:
        receipt SUCCEEDED and accepted on L2 -> "sent"; REVERTED -> "failed" (the fee was paid, nothing moved);
        a receipt not final yet, or the node knows the transaction -> "pending"; the node does not know it and the
        account's nonce is still at or below its nonce after UNKNOWN_RELEASE_S / NONCE_MEMORY_S -> "dropped"."""
        with self.lock:
            now = time.time()
            todo = self._to_ask(now)
            if not todo:
                return []
            try:
                receipts = self.rpc.receipts([e.tx_hash for _, e in todo])
                account_nonce = self.rpc.nonce(self._account)
            except StarknetRpcError:
                return []
            return [pid for (pid, entry), r in zip(todo, receipts) if self._judge(pid, entry, r, account_nonce, now)]

    def _await_receipts(self, pid: str, entry: _Pending) -> None:
        deadline = time.monotonic() + RECEIPT_WAIT_S
        while True:
            try:
                (receipt,) = self.rpc.receipts([entry.tx_hash])
                self._judge(pid, entry, receipt, None, time.time())
            except StarknetRpcError:
                pass
            if entry.result.extra.get("mined") or time.monotonic() + RECEIPT_WAIT_POLL_S > deadline:
                break
            time.sleep(RECEIPT_WAIT_POLL_S)
        if entry.result.status == "sent" and not entry.result.extra.get("mined"):
            self._set(pid, entry, Result("pending", _NOT_MINED_YET, entry.result.tx_hash, dict(entry.result.extra)))

    def _judge(self, pid: str, entry: _Pending, receipt, account_nonce: int | None, now: float) -> bool:
        old = entry.result
        if isinstance(receipt, StarknetRpcError):
            return False
        if isinstance(receipt, dict):
            status, finality = receipt.get("execution_status"), receipt.get("finality_status")
            extra = {**old.extra}
            if "block_number" in receipt:
                extra["block"] = receipt["block_number"]
            if status == "REVERTED":
                why = receipt.get("revert_reason") or ""
                meaning = _meaning(revert_reason(why))
                new = Result("failed", "Not paid: the transaction was included but failed on-chain"
                                       f"{f' ({meaning.rstrip(chr(46))})' if meaning else ''}. Nothing left the wallet "
                                       "except the network fee.", old.tx_hash, {**extra, "mined": True})
            elif status == "SUCCEEDED" and finality in FINAL:
                if old.status == "sent" and old.extra.get("mined"):
                    return False
                new = Result("sent", None, old.tx_hash, {**extra, "mined": True})
            else:                              # known, not final yet
                if old.status not in ("unknown",):
                    return False
                new = Result("pending", _NOT_MINED_YET, old.tx_hash, extra)
        elif (receipt is None and account_nonce is not None and old.status in ("pending", "unknown")
              and account_nonce <= entry.tx["nonce"]
              and now - entry.sent_at >= (UNKNOWN_RELEASE_S if old.status == "unknown" else NONCE_MEMORY_S)):
            new = Result("dropped", "Not sent: this transaction never reached the network (the node does not know it "
                                    "and its nonce is unused), so nothing was paid. Run the request again if you still "
                                    "want to pay.", old.tx_hash, dict(old.extra))
        else:
            return False
        self._set(pid, entry, new)
        return True

    def settle_logged(self, pending_id: str, kind: str, tx_hash: str) -> str | None:
        (receipt,) = self.rpc.receipts([tx_hash])
        if isinstance(receipt, StarknetRpcError):
            raise receipt
        if receipt is None or receipt.get("finality_status") not in FINAL:
            return None
        event = "confirmed" if receipt.get("execution_status") == "SUCCEEDED" else "failed"
        with self.lock:
            self.audit(event, pendingId=pending_id, kind=kind, sentTx=tx_hash, was="pending", late=True)
        return event


