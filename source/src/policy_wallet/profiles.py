# TUNABLE PARAMETERS
MAX_PROFILES = 20                  # wallets per admin account (archived ones do not count)
MAX_LABEL_LEN = 40
ARCHIVE_DIR = ".archived"          # under root()/profiles; an archived wallet is moved here, never deleted

"""Several wallets side by side, one of them active: the folders and the chain-independent operations (used by the
admin panel, src/iceberg_engine/admin.py, and re-exported by starknet_wallet/profiles.py, which creates the wallets).

    signer_data/starknet_wallet/              root()
        active.json                           {"id": "<profile>"}: the wallet the agent signs with
        profiles/<id>/                        one wallet:
            profile.json                      {"label", "created", "admin"}: "admin" is the admin account that
                                              created it (belongs_to)
            session_keystore.json             its OWN session key (encrypted with its own password)
            signer_policy.json, wallet.json, audit.jsonl, spend.json, PAUSED

`config.home()` resolves to the active profile, so the signer and the app follow it without changes.

Signer-side module: imports only this package. Nothing here signs or holds a decrypted key.
"""

import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

import at_rest

from .config import ACTIVE_FILE, PROFILE_ID, PROFILES_DIR, active_profile, paths_in, root

DEPLOY_BLOCK_FILE = "deploy_block.json"   # the block the wallet's account was deployed in (starknet_wallet.profiles)


class ProfileError(ValueError):
    """Expected refusal, shown to the user as is."""


def profiles_dir() -> Path:
    return root() / PROFILES_DIR


def folder(pid: str) -> Path:
    if not isinstance(pid, str) or not PROFILE_ID.fullmatch(pid) or not (profiles_dir() / pid).is_dir():
        raise ProfileError("No such wallet.")
    return profiles_dir() / pid


def _read_json(path: Path) -> dict:
    try:
        v = json.loads(at_rest.read_text(path))   # Locked (another PC account's wallet) reads as missing
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(at_rest.seal_for(path, json.dumps(data, indent=2)), encoding="utf-8")
    tmp.replace(path)
    at_rest.commit(path)


def describe(pid: str) -> dict:
    """Public facts from the files only (no RPC)."""
    d = folder(pid)
    p = paths_in(d)
    meta, wallet, ks, policy = _read_json(d / "profile.json"), _read_json(p.wallet), _read_json(p.keystore), _read_json(p.policy)
    return {
        "id": pid, "label": meta.get("label") or pid, "created": meta.get("created"), "admin": meta.get("admin"),
        "session_address": ks.get("address"), "wallet": wallet.get("address"), "owner": wallet.get("owner"),
        "chain_id": policy.get("chainId"), "frozen_offchain": p.paused.exists(), "active": active_profile() == pid,
    }


def list_profiles() -> list[dict]:
    if not profiles_dir().is_dir():
        return []
    ids = sorted(e.name for e in profiles_dir().iterdir() if e.is_dir() and PROFILE_ID.fullmatch(e.name))
    return [describe(i) for i in ids if not _locked(profiles_dir() / i)]


def _locked(d: Path) -> bool:
    """A wallet encrypted for a PC account that is not logged in: not listed at all."""
    try:
        at_rest.read_text(d / "profile.json")
    except at_rest.Locked:
        return True
    except OSError:
        pass
    return False


def belongs_to(info: dict, account: str | None) -> bool:
    """Whether the wallet `info` (describe()) belongs to the admin `account`: its recorded on-chain owner once it is
    deployed, before that the admin account that created it. The owner decides, because only the owner's key can
    change the contract. A wallet with neither (created before wallets recorded their admin) belongs to nobody."""
    who = info.get("owner") or info.get("admin")
    return isinstance(account, str) and isinstance(who, str) and who.lower() == account.lower()


def _meta(label: str, admin: str | None) -> dict:
    out = {"label": label, "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if admin is not None:
        out["admin"] = admin
    return out


def _new_id(label: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:24] or "wallet"
    if not base[0].isalnum():
        base = "w" + base
    pid, n = base, 2
    while (profiles_dir() / pid).exists():
        pid, n = f"{base}-{n}", n + 1
    return pid


def _label(label: object) -> str:
    if not isinstance(label, str) or not label.strip() or len(label.strip()) > MAX_LABEL_LEN:
        raise ProfileError(f"Give the wallet a name of 1 to {MAX_LABEL_LEN} characters.")
    if any(not c.isprintable() for c in label):
        raise ProfileError("The name has hidden characters.")
    return label.strip()


def set_active(pid: str) -> None:
    folder(pid)
    root().mkdir(parents=True, exist_ok=True)
    _write_json(root() / ACTIVE_FILE, {"id": pid})


def archive(pid: str) -> None:
    """Move a wallet out of the list. Its keystore is kept (it may still hold gas or be a live session key)."""
    d = folder(pid)
    if active_profile() == pid:
        raise ProfileError("This is the active wallet. Make another one active first.")
    dest = profiles_dir() / ARCHIVE_DIR
    dest.mkdir(exist_ok=True)
    d.replace(dest / f"{pid}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}")
    at_rest.forget(d)


def delete(pid: str) -> None:
    """Permanently delete a wallet profile folder from disk. Clears active.json if it was active."""
    d = folder(pid)
    if active_profile() == pid:
        (root() / ACTIVE_FILE).unlink(missing_ok=True)
    shutil.rmtree(d)
    at_rest.forget(d)


def freeze(pid: str, by: str = "admin panel") -> None:
    p = paths_in(folder(pid)).paused
    if not p.exists():
        p.write_text(json.dumps({"at": datetime.now(timezone.utc).isoformat(), "by": by}), encoding="utf-8")


def unfreeze_local(pid: str) -> None:
    paths_in(folder(pid)).paused.unlink(missing_ok=True)
