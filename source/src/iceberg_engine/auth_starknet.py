# TUNABLE PARAMETERS
MAX_SIGNATURE_FELTS = 32          # a Starknet account's signature of one message: [r, s] for a one-key account, more
                                  # for an account with a guardian or several signers
VALID = frozenset({0x56414C4944, 1})   # is_valid_signature's answer: 'VALID' (SNIP-6), or 1 from older accounts
SIGNATURE_ENTRYPOINTS = ("is_valid_signature", "isValidSignature")   # SNIP-6 name first, then the older camelCase one
STATEMENT = "Iceberg admin login. Signing proves you hold this account. It sends no transaction and costs nothing."

"""Admin login on Starknet (auth.py dispatches here when this process runs on Starknet).

The admin signs SNIP-12 typed data (revision 1) in their Starknet wallet (Argent X, Braavos) on the owner page
(owner_bridge.py); the engine then asks the admin's own account contract whether the signature is its own
(SNIP-6 is_valid_signature) through the RPC. A Starknet account defines its own signature scheme (one key, a
guardian, several signers), so there is no local check as on Ethereum, where auth.verify recovers the signer of a
personal_sign message with no network at all.

What this trusts: the RPC's answer. Whoever runs the RPC the login uses could make any signature look valid, and
so log in as any admin on this computer. An admin login changes local files and builds owner transactions; every
on-chain change still needs the owner's own wallet to sign it. The RPC is the one the panel uses (saved, or
POLICY_WALLET_RPC_URL), or one chosen for the login when there is none yet: it must answer as this Starknet network,
and it becomes the admin's own RPC choice once the login succeeds. The account must be deployed (a wallet deploys
it with its first transaction): an undeployed account cannot answer.

The typed data names the app, this network and a fresh 128-bit nonce: a signature made for another login, another
network or another app is refused. One signature logs in once (auth.op_admin_wait).

Not on Starknet in this version: the phone channel (MetaMask on a phone) and local PC accounts, which are bound to
an Ethereum address; both are refused with the chain's name.
"""

import secrets
from datetime import datetime, timezone

from core import chain

from . import EngineError


def typed_data(nonce: int, issued: str) -> dict:
    """The SNIP-12 (revision 1) message the admin signs."""
    from starknet_wallet.policy import KNOWN_CHAINS
    return {
        "types": {
            "StarknetDomain": [{"name": "name", "type": "shortstring"}, {"name": "version", "type": "shortstring"},
                               {"name": "chainId", "type": "shortstring"}, {"name": "revision", "type": "shortstring"}],
            "Login": [{"name": "statement", "type": "string"}, {"name": "nonce", "type": "felt"},
                      {"name": "issued", "type": "string"}],
        },
        "primaryType": "Login",
        "domain": {"name": "Iceberg", "version": "1", "chainId": KNOWN_CHAINS[chain.active().key], "revision": "1"},
        "message": {"statement": STATEMENT, "nonce": hex(nonce), "issued": issued},
    }


def _login_rpc(params: dict) -> str:
    """The RPC the login is checked through: the panel's own, else one chosen now (a preset id or a URL), which must
    answer as this network."""
    from . import admin_starknet
    url = admin_starknet._rpc_url()
    chosen = params.get("rpc")
    if not url and chosen is None:
        raise EngineError("refused", f"Choose a {chain.active().name} RPC for the login (a preset or a URL): the "
                                     "engine asks your account through it whether the signature is yours.")
    if not url:
        if not isinstance(chosen, str) or len(chosen) > 500:
            raise EngineError("bad_request", "rpc must be a preset id or a URL")
        url = next((u for pid, _, u in admin_starknet.STARKNET_RPC_PRESETS if pid == chosen), chosen.strip())
        _check_rpc(url)
    return url


def _check_rpc(url: str) -> None:
    from urllib.parse import urlsplit
    from starknet_wallet.policy import KNOWN_CHAINS, chain_id_int
    from starknet_wallet.rpc import StarknetRpc, StarknetRpcError
    parts = urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme not in ("http", "https") or not parts.hostname or (parts.scheme == "http" and not local):
        raise EngineError("refused", "Use an https:// URL (plain http only for 127.0.0.1 / localhost).")
    probe = StarknetRpc(url)
    try:
        got = probe.chain_id()
    except (StarknetRpcError, ValueError, OSError) as e:
        raise EngineError("rpc", f"That RPC did not answer: {e}") from None
    finally:
        probe.close()
    if got != chain_id_int(KNOWN_CHAINS[chain.active().key]):
        raise EngineError("refused", f"That RPC is not on {chain.active().name} (it reports chain {got:#x}).")


def op_admin_begin(params: dict, event) -> dict:
    from .admin import _open
    from .owner_bridge import BRIDGE
    if params.get("via", "browser") != "browser":
        raise EngineError("refused", f"Signing in from a phone is not available on {chain.active().name} in this "
                                     "version. Sign in with Argent X or Braavos in this computer's browser.")
    url = _login_rpc(params)
    for old in BRIDGE.open_logins():   # one login at a time: an older page can no longer log anyone in
        BRIDGE.cancel(old.token)
    issued = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    td = typed_data(secrets.randbits(128), issued)
    text = f"{STATEMENT}\nNetwork: {chain.active().name}\nIssued: {issued}"
    tx = {"starknet": True, "message": text, "typed_data": td, "accounts": [], "chainId": td["domain"]["chainId"],
          "chain_name": chain.active().name}
    try:
        a = BRIDGE.register("Log in as admin", [], tx, {"action": "login", "message": text, "via": "browser",
                                                         "rpc": url, "rpc_chosen": params.get("rpc") is not None})
    except ValueError as e:
        raise EngineError("refused", str(e)) from None
    link = BRIDGE.url(a.token)
    return {**a.public(), "url": link, "opened": _open(link)}


def verify(a) -> str:
    """The account (0x + 64 hex) whose contract accepts the reported signature of this login's typed data."""
    from starknet_py.utils.typed_data import TypedData
    from starknet_wallet.rpc import StarknetRpc, StarknetRpcError
    if not a.account or not isinstance(a.signature, list) or not 1 <= len(a.signature) <= MAX_SIGNATURE_FELTS:
        raise EngineError("refused", "The signature could not be read.")
    account, sig = int(a.account, 16), [int(x, 16) for x in a.signature]
    digest = TypedData.from_dict(a.tx["typed_data"]).message_hash(account)
    r = StarknetRpc(a.meta["rpc"])
    out, errors = None, []
    try:
        for name in SIGNATURE_ENTRYPOINTS:     # an account without the SNIP-6 name answers to the older one
            try:
                out = r.view(account, name, digest, len(sig), *sig)
                break
            except StarknetRpcError as e:
                if e.transport or e.unreached:
                    raise EngineError("rpc", f"The RPC did not answer while checking the signature: {e}") from None
                errors.append(e)
    finally:
        r.close()
    if out is None:
        raise EngineError("refused", f"Your account {a.account} did not accept the signature (is it deployed on "
                                     f"{chain.active().name}?): {str(errors[0])[:200]}")
    if not out or out[0] not in VALID:
        raise EngineError("refused", "The signature is not your account's.")
    return a.account


def after_login(a) -> None:
    """An RPC chosen for the login becomes the admin's own RPC choice (policy_wallet/config.py rpc_scope)."""
    if a.meta.get("rpc_chosen"):
        from policy_wallet import config
        config.save_rpc_url(a.meta["rpc"])


def unavailable(what: str):
    """auth ops for what Starknet does not have here (`what` carries its verb)."""
    def op(params: dict, event) -> dict:
        raise EngineError("refused", f"{what} not available on {chain.active().name} in this version.")
    return op


UNAVAILABLE = {
    "auth.admin.phone.begin": "Signing in from a phone is",
    "auth.account.create.begin": "PC accounts are",
    "auth.account.login": "PC accounts are",
    "admin.account.password": "PC accounts are",
}
