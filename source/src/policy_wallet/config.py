"""Settings and file locations for the session signer.

The signer runs inside the Iceberg process (single-process design); the signer-side modules (config, keystore,
rpc, signer_policy, signer) still import no other Iceberg package except approval.models, so they stay small and
easy to review.
"""

# TUNABLE PARAMETERS
RPC_TIMEOUT_S = 30
RECEIPT_WAIT_S = 24                # after a payment is broadcast, the approval waits this long for its receipt
                                   # before answering; no receipt by then is reported as "pending"
RECEIPT_WAIT_POLL_S = 2            # ... asking the RPC this often while it waits
RECEIPT_FOLLOW_S = 3600            # an unconfirmed broadcast is asked about again (before each new payment, on wallet
                                   # status reads) for this long; after that it keeps its last state and stays counted
UNKNOWN_RELEASE_S = 36             # an "unknown" broadcast (RPC reply lost or wrong) the node still does not know after
                                   # this long, with its nonce unused, is treated as never sent: nonce and limits freed
SCRYPT_N = 2 ** 17                 # keystore KDF cost
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 256 * 1024 * 1024
MIN_PASSWORD_LEN = 12             # session-key password (set when a wallet is created in the admin panel)
PROFILES_DIR = "profiles"          # one folder per wallet under root(); see profiles.py
ACTIVE_FILE = "active.json"        # names the profile the agent signs with
RPC_FILE = "rpc.json"              # RPC URL saved before accounts had their own: still the fallback, never written now
RPC_DIR = "rpc"                    # one RPC file per account address (under root(); may hold an API key)
LOGIN_RPC_FILE = "login.json"      # in RPC_DIR: the RPC the last admin login was checked through

import json

import app_paths
import at_rest
import os
import re
from pathlib import Path

REPO_ROOT = app_paths.app_root()   # shipped files; read-only
PROFILE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")


# Set by the engine (iceberg_engine/__init__.py, from core.chain): () -> the folder under signer_data/ of the chain this
# process runs on (starknet_wallet). The wallets, the RPC choice and sealed files are kept there.
data_folder = lambda: "starknet_wallet"   # noqa: E731


def root() -> Path:
    """signer_data/<data_folder()> (gitignored; signer_data/starknet_wallet), or ICEBERG_SESSION_ROOT. Holds the
    profiles and the active pointer."""
    return Path(os.environ.get("ICEBERG_SESSION_ROOT") or app_paths.data("signer_data", data_folder()))


def active_profile() -> str | None:
    """Id of the active profile (root()/active.json), or None when the admin panel never made one active."""
    try:
        pid = json.loads((root() / ACTIVE_FILE).read_text(encoding="utf-8")).get("id")
    except (OSError, ValueError, AttributeError):
        return None
    return pid if isinstance(pid, str) and PROFILE_ID.fullmatch(pid) and (root() / PROFILES_DIR / pid).is_dir() else None


def home() -> Path:
    """The folder of the wallet the signer uses:
    ICEBERG_SESSION_HOME if set (tests use a temp folder), else the active profile (profiles.py), else root()
    itself (no wallet made active yet)."""
    if "ICEBERG_SESSION_HOME" in os.environ:
        return Path(os.environ["ICEBERG_SESSION_HOME"])
    pid = active_profile()
    return root() / PROFILES_DIR / pid if pid else root()


class _Paths:
    """Files the signer keeps. Secrets are encrypted; nothing here holds a usable key on its own."""

    def __init__(self, folder=home):
        self._folder = folder

    keystore = property(lambda self: self._folder() / "session_keystore.json")  # encrypted session key
    policy = property(lambda self: self._folder() / "signer_policy.json")       # the signer's own allowlists and limits
    wallet = property(lambda self: self._folder() / "wallet.json")              # deployed account address (public)
    audit = property(lambda self: self._folder() / "audit.jsonl")               # decisions only, never secrets
    spend = property(lambda self: self._folder() / "spend.json")                # signer-side daily spend
    paused = property(lambda self: self._folder() / "PAUSED")                   # off-chain freeze switch


Paths = _Paths()


def paths_in(folder: Path) -> _Paths:
    """The same files for one specific folder (the admin panel reads profiles that are not active)."""
    return _Paths(lambda: folder)


def ensure_home() -> None:
    home().mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home(), 0o700)
    except OSError:
        pass  # Windows ignores POSIX modes; the folder inherits the user profile ACL


# Set by the engine (iceberg_engine/auth.py): () -> the account address whose RPC applies now, or None. Each account
# has its own RPC choice, so one account's setting (and its API key) never changes what another account uses.
rpc_scope = lambda: None   # noqa: E731
_ADDRESS = re.compile(r"0x[0-9a-f]{64}")   # a Starknet account (canonical form)


def _own_rpc_file() -> Path | None:
    who = rpc_scope()
    return root() / RPC_DIR / f"{who.lower()}.json" if isinstance(who, str) and _ADDRESS.fullmatch(who) else None


def _read_rpc(path: Path) -> str | None:
    try:
        url = json.loads(at_rest.read_text(path)).get("url")
    except (OSError, ValueError, AttributeError):
        return None
    return url if isinstance(url, str) and url else None


def saved_rpc_url() -> str | None:
    """The RPC URL this account saved (root()/rpc/<address>.json), else the older shared root()/rpc.json, or None."""
    own = _own_rpc_file()
    return (own and _read_rpc(own)) or _read_rpc(root() / RPC_FILE)


def rpc_source() -> str:
    """Where rpc_url() comes from: "saved" (admin panel), "env" (POLICY_WALLET_RPC_URL) or "default" (none chosen)."""
    if saved_rpc_url():
        return "saved"
    return "env" if os.environ.get("POLICY_WALLET_RPC_URL") else "default"


def rpc_origin() -> str:
    """Finer than rpc_source(): "own" (this account's file), "shared" (the older root()/rpc.json, which every account
    falls back to), "env" or "default". The admin panel uses it to say what Reset can and cannot change."""
    own = _own_rpc_file()
    if own and _read_rpc(own):
        return "own"
    if _read_rpc(root() / RPC_FILE):
        return "shared"
    return "env" if os.environ.get("POLICY_WALLET_RPC_URL") else "default"


def rpc_origin_after_reset() -> str:
    """What rpc_origin() becomes after Reset (save_rpc_url(None)): it deletes this account's own file, or the shared one
    only when nobody is logged in."""
    if _own_rpc_file() and _read_rpc(root() / RPC_FILE):
        return "shared"
    return "env" if os.environ.get("POLICY_WALLET_RPC_URL") else "default"


def rpc_url() -> str:
    """The admin panel's saved choice, else POLICY_WALLET_RPC_URL, else "" (no default provider: the owner picks one)."""
    return saved_rpc_url() or os.environ.get("POLICY_WALLET_RPC_URL", "")


def save_rpc_url(url: str | None) -> None:
    """Save (or with None, forget) the RPC URL. The file may hold an API key: owner-only where the OS allows."""
    _write_rpc(_own_rpc_file() or root() / RPC_FILE, url)      # nobody logged in (tests, CLI): the old shared file


def login_rpc_url() -> str | None:
    """The RPC the last admin login was checked through (the admin's account contract says whether a signature is
    its own). None when there is none."""
    return _read_rpc(root() / RPC_DIR / LOGIN_RPC_FILE)


def save_login_rpc_url(url: str | None) -> None:
    _write_rpc(root() / RPC_DIR / LOGIN_RPC_FILE, url)


def _write_rpc(path: Path, url: str | None) -> None:
    if url is None:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(at_rest.seal_for(path, json.dumps({"url": url})) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass   # Windows: the folder inherits the user profile ACL
    tmp.replace(path)
