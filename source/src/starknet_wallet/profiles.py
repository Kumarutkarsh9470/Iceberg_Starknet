# TUNABLE PARAMETERS
CHAIN_KEY = "starknet-sepolia"     # the only Starknet network a wallet is created for (starknet_wallet.policy.KNOWN_CHAINS)
DEFAULT_PER_TX = "5"               # STRK the signer allows per payment until the deployment sets the account's own
DEFAULT_DAILY = "10"               # STRK per UTC day, likewise (the admin chooses both when deploying)

"""Starknet wallets side by side, one of them active: the folders and files of policy_wallet/profiles.py, with a Stark
session key and a Starknet signer policy (starknet_wallet/policy.py).

They sit under this chain's own data folder (policy_wallet/config.py root(): signer_data/starknet_wallet), so an
Ethereum wallet never shows up in a Starknet run, nor the other way round:

    profiles/<id>/
        profile.json            {"label", "created", "admin"}: "admin" is the Starknet account that created it
        session_keystore.json   its own session key, encrypted with its own password; "address" holds the public key
                                (0x + 64 hex), which is what the account contract knows the session by
        signer_policy.json      {"chain", "chainId", "maxPerTx", "dailyLimit", "sessionExpiresAt"} (STRK)
        wallet.json             {"address", "chainId", "owner"}: written only after the engine read the account's owner
                                through its own RPC (iceberg_engine/admin_starknet.py)
        queued.json             owner calls queued on the account's timelock, so they can be run when due
        deploy_block.json       the block the account was deployed in (the on-chain views read events from there)
        audit.jsonl, spend.json, PAUSED     as on Ethereum (the signer's own files)

Listing, activating, archiving, deleting and the off-chain freeze switch do not depend on the chain: they are
policy_wallet.profiles' own functions, re-exported here. Nothing here signs or holds a decrypted key after create().
"""
import os

from starknet_py.net.signer.key_pair import KeyPair

import at_rest
from core import chain
from policy_wallet import profiles as _base
from policy_wallet.config import MIN_PASSWORD_LEN, paths_in
from policy_wallet.keystore import encrypt_key, write_new
from policy_wallet.signer_policy import PolicyFileError

from .policy import KNOWN_CHAINS, StarknetSignerPolicy, to_base

ProfileError = _base.ProfileError
archive, belongs_to, delete, describe, folder = _base.archive, _base.belongs_to, _base.delete, _base.describe, _base.folder
freeze, unfreeze_local, list_profiles, set_active = _base.freeze, _base.unfreeze_local, _base.list_profiles, _base.set_active
QUEUED_FILE = "queued.json"


def _account(text: str | None, what: str) -> str:
    """A Starknet account in canonical form (0x + 64 lowercase hex), or ProfileError."""
    try:
        return chain.CHAINS[CHAIN_KEY].canonical(text)
    except (TypeError, ValueError):
        raise ProfileError(f"{what} is not a Starknet address.") from None


def create(label: str, password: str, admin: str | None = None) -> dict:
    """A new wallet with its own Stark session key, encrypted with `password`. Only the public key leaves this
    function. `admin`: the Starknet account creating it; the wallet belongs to it until it is deployed."""
    label = _base._label(label)
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise ProfileError(f"The password needs at least {MIN_PASSWORD_LEN} characters.")
    admin = _account(admin, "The admin account") if admin is not None else None
    if len([w for w in list_profiles() if admin is None or belongs_to(w, admin)]) >= _base.MAX_PROFILES:
        raise ProfileError(f"At most {_base.MAX_PROFILES} wallets. Archive one first.")
    pid = _base._new_id(label)
    d = _base.profiles_dir() / pid
    d.mkdir(parents=True)
    at_rest.forget(d)      # a deleted wallet's name used again: its old files are not expected here
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    pair = KeyPair.generate()
    public = f"0x{pair.public_key:064x}"
    data = encrypt_key(pair.private_key.to_bytes(32, "big"), password, public)
    pair = None
    write_new(paths_in(d).keystore, data)
    policy = StarknetSignerPolicy.from_json({"chain": CHAIN_KEY, "chainId": KNOWN_CHAINS[CHAIN_KEY],
                                             "maxPerTx": DEFAULT_PER_TX, "dailyLimit": DEFAULT_DAILY})
    _base._write_json(paths_in(d).policy, policy.to_json())
    meta = {"label": label, "created": _base._meta(label, None)["created"]}
    if admin is not None:
        meta["admin"] = admin
    _base._write_json(d / "profile.json", meta)
    return describe(pid)


def policy_raw(pid: str) -> dict:
    return _base._read_json(paths_in(folder(pid)).policy)


def _save_policy(pid: str, raw: dict) -> None:
    """Validate first, then replace: a refused edit leaves the old file untouched."""
    try:
        StarknetSignerPolicy.from_json(raw)
    except (PolicyFileError, ValueError) as e:
        raise ProfileError(str(e)) from None
    _base._write_json(paths_in(folder(pid)).policy, raw)


def set_limits(pid: str, per_tx: str, daily: str, *, expires_at: int | None = None, update_expiry: bool = False) -> None:
    """The signer's own STRK limits (decimal strings), kept equal to the account's STRK limits."""
    try:
        per, day = to_base(per_tx), to_base(daily)
    except (PolicyFileError, ValueError):
        raise ProfileError("Enter the limits as plain STRK amounts, e.g. 5.") from None
    if per <= 0 or day <= 0:
        raise ProfileError("Limits must be greater than zero.")
    if per > day:
        raise ProfileError("The per-payment limit cannot be above the daily limit.")
    raw = policy_raw(pid)
    raw["maxPerTx"], raw["dailyLimit"] = per_tx, daily
    if update_expiry:
        if expires_at is None:
            raw.pop("sessionExpiresAt", None)
        else:
            raw["sessionExpiresAt"] = expires_at
    _save_policy(pid, raw)


def set_session_expiry(pid: str, expires_at: int | None) -> None:
    raw = policy_raw(pid)
    if expires_at is None:
        raw.pop("sessionExpiresAt", None)
    else:
        raw["sessionExpiresAt"] = expires_at
    _save_policy(pid, raw)


def record_wallet(pid: str, address: str, owner: str, chain_id: str) -> None:
    """Called after the engine read the account's owner through its own RPC (iceberg_engine/admin_starknet.py)."""
    d = folder(pid)
    wallet, owner = _account(address, "The account"), _account(owner, "The owner")
    session = _base._read_json(paths_in(d).keystore).get("address")
    if isinstance(session, str) and session.lower() == wallet:
        raise ProfileError("That is this wallet's session key, not its account contract.")
    if policy_raw(pid).get("chainId") != chain_id:
        raise ProfileError(f"The RPC is on {chain_id}, but this wallet is set up for {policy_raw(pid).get('chainId')}.")
    _base._write_json(paths_in(d).wallet, {"address": wallet, "chainId": chain_id, "owner": owner})


def deploy_block(pid: str, address: str, chain_id: str) -> int | None:
    """The block the account at `address` was deployed in, as recorded for it on `chain_id`; None when unknown."""
    raw = _base._read_json(folder(pid) / _base.DEPLOY_BLOCK_FILE)
    b = raw.get("block")
    same = str(raw.get("address", "")).lower() == str(address).lower() and raw.get("chainId") == chain_id
    return b if same and type(b) is int and b >= 0 else None


def remember_deploy_block(pid: str, address: str, chain_id: str, block: int) -> None:
    _base._write_json(folder(pid) / _base.DEPLOY_BLOCK_FILE,
                      {"address": _account(address, "The account"), "chainId": chain_id, "block": int(block)})


# ---- owner calls waiting on the account's timelock (queue_call ... execute_queued)

def queued(pid: str) -> dict[int, dict]:
    """{queued id: {"entrypoint", "calldata": [int], "title"}} as recorded when the queueing transaction was mined.
    Only a convenience: before running one the engine checks its hash against the account's own record."""
    raw = _base._read_json(folder(pid) / QUEUED_FILE)
    out = {}
    for k, v in raw.items():
        try:
            out[int(k)] = {"entrypoint": str(v["entrypoint"]), "calldata": [int(x) for x in v["calldata"]],
                           "title": str(v.get("title") or v["entrypoint"])}
        except (KeyError, TypeError, ValueError):
            continue
    return out


def remember_queued(pid: str, queued_id: int, entrypoint: str, calldata: list[int], title: str) -> None:
    raw = {str(k): v for k, v in queued(pid).items()}
    raw[str(queued_id)] = {"entrypoint": entrypoint, "calldata": [int(x) for x in calldata], "title": title}
    _base._write_json(folder(pid) / QUEUED_FILE, raw)


def forget_queued(pid: str, queued_id: int) -> None:
    raw = {str(k): v for k, v in queued(pid).items() if k != queued_id}
    _base._write_json(folder(pid) / QUEUED_FILE, raw)

