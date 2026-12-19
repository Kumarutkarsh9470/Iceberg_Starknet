# TUNABLE PARAMETERS
MAGIC = "ICEBERG-SEALED-1 "     # first characters of a sealed file (or of each sealed line of a .jsonl log)
DATA_KEY_BYTES = 32
NONCE_BYTES = 24                # XChaCha20-Poly1305
KDF_SALT_BYTES = 32
KDF_N = 16384                   # scrypt cost for the key that wraps an account's data key
KDF_R = 8
KDF_P = 1
ACCOUNT_TAG_BYTES = 8           # short hash of the account address in each envelope (which key, not who)
PLAIN_NAMES = frozenset({"accounts.json", "active.json", "rpc.json"})   # under the data root, read before any login
# Security files: what decides whether and how much may be signed. In strict mode (a PC account login) each one under
# the data root carries a sealed version and its own path, and the account's integrity record lists the version
# last seen: a missing, plain, moved, older or altered copy is refused (Integrity) instead of read as a default.
STRICT_NAMES = frozenset({"signer_policy.json", "contacts.json", "rules.json", "spend.json", "wallet.json",
                          "sent_log.json", "sent_log_usdc.json", "sent_log_nft.json"})
INTEGRITY_DIR = "integrity"     # under the data root: one sealed record per PC account (<account tag>.json)
SKIP_DIRS = frozenset({".archived", INTEGRITY_DIR})   # never scanned: archived wallets are not read again
REPLACE_RETRIES = 5             # os.replace can fail briefly on Windows while another program holds the file
REPLACE_RETRY_DELAY_S = 0.05

"""Files on this PC encrypted with the logged-in PC account's key (account wallets, address books, rules, RPC
settings with API keys, run records, audit logs).

    password --scrypt--> wrapping key --XChaCha20-Poly1305--> data key (random, one per account, in accounts.json)
    data key --XChaCha20-Poly1305--> each file / each log line

The data key exists in memory only while that account is logged in (unlock / lock). A password change re-wraps the
data key; nothing else is rewritten. Writes are sealed while an account is unlocked; with no account logged in (an
admin by MetaMask only, the CLI, tests) they stay plain. Reads accept both, so plain files written before this are
read as before and sealed on their next write. A sealed file of an account that is not logged in reads as absent
(Locked): its wallets, books and runs are simply not shown.

Integrity (strict mode, the PC account login only): a sealed envelope cannot be forged without the data key, but
an old sealed copy, a copy of another file of the same account, a deleted file or a plain file put in its place
could still be. Security files (STRICT_NAMES) are therefore sealed with a version number and their path relative
to the data root, both bound as associated data, and root()/integrity/<account tag>.json (sealed) records the
highest version seen of each. Reads refuse with Integrity (not an OSError, so no caller takes it for "no file
yet") when a listed file is missing, plain, sealed for another path or account, altered, or older than recorded.
Writers call commit(path) after the new file is in place, which records its version. The record of an account
that is missing or cannot be opened refuses every security file until the owner accepts the current files
(rebaseline, behind the account password). Not detected: the whole data root, record included, put back to an
older copy; that needs a counter outside this folder (a TPM or the OS keystore).

Not covered: the files every account needs before logging in (accounts.json with addresses and labels, the active
wallet id, the shared default RPC), key stores (already scrypt-encrypted by their own password), and files
written by other programs (Tor, the RPC crawler, unlinkable_api). Local only: nothing leaves the machine.
"""

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

from Crypto.Cipher import ChaCha20_Poly1305

_LOCK = threading.RLock()
_KEY: bytes | None = None
_TAG: str | None = None
_STRICT = False                 # integrity checks on (a PC account login); off for tests, the CLI, plain unlock()
_MANIFEST: dict[str, int] | None = None   # relative path -> highest version seen (strict mode only)
_BROKEN: str | None = None      # why the integrity record cannot be used; every security file refuses until accepted
_COUNTER = 0                    # the integrity record's own version (bound into its envelope)


class Locked(OSError):
    """A sealed file whose account is not logged in on this PC (read it as absent)."""


class Integrity(Exception):
    """A security file was removed, replaced, rolled back or altered outside Iceberg. NOT an OSError: it must never
    be read as "no file yet" (defaults). The owner can review and accept the current files (auth.account.integrity)."""

    def __init__(self, path, problem: str):
        self.path, self.problem = str(path), problem
        super().__init__(f"{Path(str(path)).name}: {problem}. Nothing that depends on it is used until you review "
                         "it: Account > Check file integrity.")


def _tag(address: str) -> str:
    return hashlib.sha256(b"iceberg-account|" + address.lower().encode()).hexdigest()[:2 * ACCOUNT_TAG_BYTES]


def _aead(key: bytes, nonce: bytes, aad: bytes):
    c = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    c.update(aad)
    return c


# ---------------------------------------------------------------- the account's data key

def _key_aad(address: str, strict: bool) -> bytes:
    # The strict flag is bound into the wrapped key: removing it from accounts.json does not open the key.
    return b"iceberg-data-key|" + (b"strict|" if strict else b"") + address.lower().encode()


def new_wrapped_key(address: str, password: str, strict: bool = False) -> tuple[bytes, dict]:
    """A fresh data key for `address` and its wrapped form for accounts.json."""
    key = secrets.token_bytes(DATA_KEY_BYTES)
    return key, wrap_key(address, password, key, strict)


def wrap_key(address: str, password: str, key: bytes, strict: bool = False) -> dict:
    salt, nonce = secrets.token_bytes(KDF_SALT_BYTES), secrets.token_bytes(NONCE_BYTES)
    kek = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=KDF_N, r=KDF_R, p=KDF_P, dklen=32)
    ct, mac = _aead(kek, nonce, _key_aad(address, strict)).encrypt_and_digest(key)
    return {"kdf": "scrypt", "N": KDF_N, "r": KDF_R, "p": KDF_P, "salt": salt.hex(), "nonce": nonce.hex(),
            "ct": (ct + mac).hex()}


def unwrap_key_mode(address: str, password: str, wrapped: dict) -> tuple[bytes, bool]:
    """(data key, whether it was wrapped strict). ValueError when the password or the record is wrong."""
    try:
        kek = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(wrapped["salt"]), n=int(wrapped["N"]),
                             r=int(wrapped["r"]), p=int(wrapped["p"]), dklen=32)
        nonce, raw = bytes.fromhex(wrapped["nonce"]), bytes.fromhex(wrapped["ct"])
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError("data key could not be unwrapped") from e
    for strict in (True, False):
        try:
            return _aead(kek, nonce, _key_aad(address, strict)).decrypt_and_verify(raw[:-16], raw[-16:]), strict
        except (TypeError, ValueError):
            continue
    raise ValueError("data key could not be unwrapped")


def unwrap_key(address: str, password: str, wrapped: dict) -> bytes:
    """ValueError when the password or the record is wrong."""
    return unwrap_key_mode(address, password, wrapped)[0]


def unlock(address: str, key: bytes, strict: bool = False, fresh: bool = False) -> None:
    """Log the account in. `strict`: integrity checks on (the PC account login). `fresh`: the account has just been
    made strict, so a missing integrity record is started now instead of refused."""
    global _KEY, _TAG, _STRICT, _MANIFEST, _BROKEN
    with _LOCK:
        _KEY, _TAG, _STRICT, _MANIFEST, _BROKEN = bytes(key), _tag(address), bool(strict), None, None
        if strict:
            _load_manifest(fresh)


def lock() -> None:
    global _KEY, _TAG, _STRICT, _MANIFEST, _BROKEN
    with _LOCK:
        _KEY, _TAG, _STRICT, _MANIFEST, _BROKEN = None, None, False, None, None


def unlocked_for(address: str | None) -> bool:
    return bool(address) and _KEY is not None and _TAG == _tag(address)


def current_key() -> bytes | None:
    return _KEY


def account_tag() -> str | None:
    """The logged-in PC account's short tag (which key seals its files, not who it is); None when locked."""
    return _TAG if _KEY is not None else None


def strict() -> bool:
    return _STRICT and _KEY is not None


# ---------------------------------------------------------------- sealing text

def _aad(tag: str, env: dict) -> bytes:
    """v1 envelopes: MAGIC + account tag. v2 (security files): also the version and the path, so neither can be
    changed without the key."""
    if "v" not in env and "p" not in env:
        return (MAGIC + tag).encode()
    v, rel = env["v"], env["p"]
    if type(v) is not int or v < 0 or not isinstance(rel, str):
        raise ValueError("bad envelope")
    return (MAGIC + tag + "|v" + str(v) + "|p" + rel).encode()


def _envelope(key: bytes, tag: str, text: str, version: int | None = None, rel: str | None = None) -> str:
    env = {"a": tag} if version is None else {"a": tag, "v": version, "p": rel}
    nonce = secrets.token_bytes(NONCE_BYTES)
    ct, mac = _aead(key, nonce, _aad(tag, env)).encrypt_and_digest(text.encode("utf-8"))
    env |= {"n": nonce.hex(), "c": base64.b64encode(ct + mac).decode()}
    return MAGIC + json.dumps(env, separators=(",", ":"))


def _parse(text: str) -> dict:
    env = json.loads(text[len(MAGIC):])
    if not isinstance(env, dict) or not isinstance(env.get("a"), str):
        raise ValueError("bad envelope")
    return env


def _open(key: bytes, tag: str, env: dict) -> str:
    raw = base64.b64decode(env["c"])
    return _aead(key, bytes.fromhex(env["n"]), _aad(tag, env)).decrypt_and_verify(raw[:-16], raw[-16:]).decode("utf-8")


def seal(text: str) -> str:
    """`text` sealed with the logged-in account's key; unchanged when no account is logged in."""
    with _LOCK:
        key, tag = _KEY, _TAG
    if key is None:
        return text
    return _envelope(key, tag, text)


def is_sealed(text: str) -> bool:
    return text.startswith(MAGIC)


def unseal(text: str) -> str:
    """Plain text back as is; a sealed one opened, or Locked when its account is not logged in (or it was altered)."""
    if not is_sealed(text):
        return text
    with _LOCK:
        key, tag = _KEY, _TAG
    try:
        env = _parse(text)
        if key is None or env["a"] != tag:
            raise Locked("sealed by an account that is not logged in")
        return _open(key, tag, env)
    except Locked:
        raise
    except (KeyError, TypeError, ValueError) as e:
        raise Locked("sealed file could not be opened") from e


def unseal_with(text: str, address: str, key: bytes) -> str:
    """Like unseal, with another account's data key (the cloud key page's gas account, unlocked for that page only:
    nothing global changes). Locked when the text is sealed for any other account."""
    if not is_sealed(text):
        return text
    tag = _tag(address)
    try:
        env = _parse(text)
        if env["a"] != tag:
            raise Locked("sealed by another account")
        return _open(key, tag, env)
    except Locked:
        raise
    except (KeyError, TypeError, ValueError) as e:
        raise Locked("sealed file could not be opened") from e


# ---------------------------------------------------------------- the integrity record (strict mode)

def _root() -> Path:
    from policy_wallet import config
    return Path(config.root()).resolve()


def _rel(path) -> str | None:
    """`path` relative to the data root, as stored in envelopes and the record ("/", lowercase on Windows)."""
    try:
        rel = Path(path).resolve().relative_to(_root())
    except ValueError:
        return None
    return os.path.normcase(str(rel)).replace("\\", "/")


def _strict_rel(path) -> str | None:
    """The record key of a security file under the data root, else None (not checked)."""
    p = Path(path)
    if p.name not in STRICT_NAMES:
        return None
    rel = _rel(p)
    if rel is None or any(part in SKIP_DIRS for part in rel.split("/")[:-1]):
        return None
    return rel


def _manifest_path(tag: str | None = None) -> Path:
    return _root() / INTEGRITY_DIR / f"{tag or _TAG}.json"


def _manifest_rel(tag: str) -> str:
    return f"{INTEGRITY_DIR}/{tag}"


def _replace(tmp: str, path: Path) -> None:
    for attempt in range(REPLACE_RETRIES):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == REPLACE_RETRIES - 1:
                raise
            time.sleep(REPLACE_RETRY_DELAY_S)


def _atomic_write(path: Path, text: str) -> None:
    """Temp file in the same folder, flushed and fsynced, then os.replace: the old file or the new one, never half."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        _replace(str(tmp), path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _save_manifest() -> None:
    """Under _LOCK. The record's own version only grows (its envelope binds it)."""
    global _COUNTER
    _COUNTER += 1
    body = json.dumps({"format": 1, "files": dict(sorted(_MANIFEST.items()))}, separators=(",", ":"))
    _atomic_write(_manifest_path(), _envelope(_KEY, _TAG, body, _COUNTER, _manifest_rel(_TAG)))


def _read_manifest(key: bytes, tag: str) -> tuple[dict[str, int], int] | None:
    """(files, record version), None when there is no record; ValueError when it cannot be opened."""
    try:
        text = _manifest_path(tag).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    try:
        env = _parse(text)
        if env["a"] != tag or env.get("p") != _manifest_rel(tag):
            raise ValueError("not this account's record")
        doc = json.loads(_open(key, tag, env))
        files = doc["files"]
        if doc.get("format") != 1 or not isinstance(files, dict) or not all(
                isinstance(k, str) and type(v) is int and v >= 0 for k, v in files.items()):
            raise ValueError("bad record")
        return files, env["v"]
    except (KeyError, TypeError, ValueError, OSError) as e:
        raise ValueError("integrity record could not be opened") from e


def init_record(address: str, key: bytes) -> None:
    """An empty integrity record for a new account (accounts.create): its first login is then strict at once."""
    global _KEY, _TAG, _MANIFEST, _COUNTER
    with _LOCK:
        saved = (_KEY, _TAG, _MANIFEST, _COUNTER)
        try:
            _KEY, _TAG, _MANIFEST, _COUNTER = bytes(key), _tag(address), {}, 0
            _save_manifest()
        finally:
            _KEY, _TAG, _MANIFEST, _COUNTER = saved


def _load_manifest(fresh: bool) -> None:
    """Under _LOCK, at a strict unlock. Records the security files of this account not listed yet (sealed before
    strict mode, or written while it was off) at their current version, and forgets wallets whose whole folder is
    gone (deleting a wallet takes its key with it: no limit is loosened by that)."""
    global _MANIFEST, _BROKEN, _COUNTER
    try:
        got = _read_manifest(_KEY, _TAG)
    except ValueError:
        _BROKEN = "this account's integrity record was changed or damaged"
        return
    if got is None and not fresh:
        _BROKEN = "this account's integrity record is missing"
        return
    _MANIFEST, _COUNTER = got if got is not None else ({}, 0)
    changed = got is None
    for rel in list(_MANIFEST):
        parts = rel.split("/")
        if len(parts) > 2 and parts[0] == "profiles" and not (_root() / parts[0] / parts[1]).is_dir():
            del _MANIFEST[rel]
            changed = True
    for path, rel in _scan():
        if rel in _MANIFEST:
            continue
        state, version, _ = _inspect(path, rel)
        if state == "ok":
            _MANIFEST[rel] = version
            changed = True
    if changed:
        _save_manifest()


def _scan():
    """(path, record key) of every security file under the data root (archived wallets left out)."""
    root = _root()
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name in STRICT_NAMES:
                p = Path(dirpath) / name
                rel = _strict_rel(p)
                if rel is not None:
                    yield p, rel


def _inspect(path: Path, rel: str, text: str | None = None) -> tuple[str, int | None, str | None]:
    """Under _LOCK. (state, version, plain text) of a security file against this account:
    ok | missing | plain | other (another account's) | altered | moved | older (than recorded)."""
    if text is None:
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return "missing", None, None
    if not is_sealed(text):
        return "plain", 0, text
    try:
        env = _parse(text)
    except (TypeError, ValueError):
        return "altered", None, None
    if env["a"] != _TAG:
        return "other", None, None
    try:
        plain = _open(_KEY, _TAG, env)
    except (KeyError, TypeError, ValueError):
        return "altered", None, None
    if "p" in env and env["p"] != rel:
        return "moved", None, None
    version = env.get("v", 0)
    if _MANIFEST is not None and version < _MANIFEST.get(rel, 0):
        return "older", version, None
    return "ok", version, plain


_PROBLEMS = {
    "missing": "it was deleted", "plain": "it was replaced by an unencrypted file",
    "other": "it was replaced by a file of another PC account", "altered": "it was changed or damaged",
    "moved": "it was replaced by a copy of another file", "older": "it was put back to an older copy",
}


def _check_strict(path: Path, rel: str, text: str | None) -> str:
    """Under _LOCK, strict mode. The plain text of a security file, or Integrity. Records a newer version."""
    if _BROKEN:
        raise Integrity(path, _BROKEN)
    listed = rel in _MANIFEST
    state, version, plain = _inspect(path, rel, text)
    if state == "ok":
        if version > _MANIFEST.get(rel, -1):
            _MANIFEST[rel] = version
            _save_manifest()
        return plain
    if state == "missing" and not listed:
        raise FileNotFoundError(str(path))
    if state == "plain" and not listed:
        return plain        # written before encryption: read as before, sealed and recorded on its next write
    if state == "other" and not listed:
        raise Locked("sealed by an account that is not logged in")
    raise Integrity(path, _PROBLEMS[state])


# ---------------------------------------------------------------- files

def read_text(path) -> str:
    """Path.read_text, opened if sealed. FileNotFoundError / Locked (an OSError) as from a missing file. Strict
    mode, security files: Integrity when the file is not the one this account last wrote (see the module text)."""
    path = Path(path)
    if not strict() or _strict_rel(path) is None:
        return unseal(path.read_text(encoding="utf-8"))
    with _LOCK:
        rel = _strict_rel(path)
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            if not (_BROKEN or (_MANIFEST is not None and rel in _MANIFEST)):
                raise
            text = None
        return _check_strict(path, rel, text)


def expect_present(path) -> None:
    """For callers that test exists() before reading (and would start from defaults): Integrity when, in strict
    mode, `path` is a security file this account wrote and it is gone."""
    path = Path(path)
    with _LOCK:
        rel = _strict_rel(path) if strict() else None
        if rel is None or path.exists():
            return
        if _BROKEN:
            raise Integrity(path, _BROKEN)
        if rel in _MANIFEST:
            raise Integrity(path, _PROBLEMS["missing"])


def commit(path) -> None:
    """After a writer put a new security file in place: record its version (strict mode). Raises Integrity if the
    file on disk is not the one just written."""
    if strict() and _strict_rel(path) is not None:
        read_text(path)


def lines(text: str) -> list[str]:
    """The lines of a .jsonl log, sealed lines opened and lines of a locked account left out."""
    out = []
    for line in text.splitlines():
        try:
            out.append(unseal(line))
        except Locked:
            continue
    return out


def seal_line(line: str) -> str:
    """One log line (no trailing newline) as it is appended."""
    return seal(line)


def _sealed_roots() -> list[Path]:
    from agent import runlog
    from policy_wallet import config
    return [Path(config.root()), Path(runlog.RUNS_DIR)]


def sealed_path(path) -> bool:
    """Whether a file at `path` holds account data: under the PolicyWallet data root (wallets, admin books and
    rules, per-account RPC files) or the run records, and not one of the files read before login (PLAIN_NAMES).
    The shared default rules and ledger next to the data root stay plain: every account starts from them."""
    p = Path(path).resolve()
    if p.name in PLAIN_NAMES:
        return False
    for r in _sealed_roots():
        try:
            p.relative_to(r.resolve())
            return True
        except ValueError:
            continue
    return False


def seal_for(path, text: str) -> str:
    """`text` as it is written to `path` (possibly through a temp or check file). A security file under the data
    root gets the next version and its path. Refuses (Integrity) to overwrite a security file that belongs to
    another or a logged-out PC account, and, in strict mode, one that fails its check: write after reading."""
    if not sealed_path(path):
        return text
    path = Path(path)
    with _LOCK:
        key, tag = _KEY, _TAG
        rel = _strict_rel(path)
        if rel is None:
            return seal(text)
        try:
            old = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            old = None
        if old is not None and is_sealed(old):
            try:
                owner = _parse(old)["a"]
            except (TypeError, ValueError):
                owner = None
            if key is None or (owner is not None and owner != tag):
                raise Integrity(path, "it belongs to a PC account that is not logged in, so it was not overwritten")
        if key is None:
            return text
        if strict():
            if old is None:
                expect_present(path)
                disk = 0
            else:
                _check_strict(path, rel, old)
                disk = _inspect(path, rel, old)[1] or 0
            version = max(_MANIFEST.get(rel, 0), disk) + 1
        else:
            disk = 0
            if old is not None and is_sealed(old):
                try:
                    env = _parse(old)
                    _open(key, tag, env)
                    disk = env.get("v", 0)
                except (KeyError, TypeError, ValueError):
                    disk = 0
            version = disk + 1
        return _envelope(key, tag, text, version, rel)


def write_text(path, text: str) -> None:
    """Atomic write of `text` to `path`, sealed as seal_for seals it, then committed."""
    path = Path(path)
    _atomic_write(path, seal_for(path, text))
    commit(path)


def copy(src, dst) -> None:
    """Copy a file, sealed again for its new path. A source sealed for another PC account is copied as it is (it
    stays unreadable here, as before)."""
    try:
        text = read_text(src)
    except Locked:
        import shutil
        shutil.copyfile(src, dst)
        return
    write_text(dst, text)


def move(src, dst) -> None:
    """Move a file to a new path; a security file is sealed again for that path and the record follows it."""
    src, dst = Path(src), Path(dst)
    if _strict_rel(src) is None and _strict_rel(dst) is None:
        src.replace(dst)
        return
    try:
        text = read_text(src)
    except Locked:
        src.replace(dst)
        return
    if is_sealed(src.read_text(encoding="utf-8")) or strict():
        write_text(dst, text)
        forget(src)
        src.unlink()
    else:
        src.replace(dst)


def forget(path) -> None:
    """Drop `path` (a file or a whole folder) from this account's record: the wallet was deleted, archived or
    made new under a reused name."""
    with _LOCK:
        if not strict() or _MANIFEST is None:
            return
        rel = _rel(path)
        if rel is None:
            return
        gone = [k for k in _MANIFEST if k == rel or k.startswith(rel + "/")]
        for k in gone:
            del _MANIFEST[k]
        if gone:
            _save_manifest()


# ---------------------------------------------------------------- review and accept (the owner's recovery)

def report() -> dict:
    """What strict mode refuses now: {"strict", "record": None | problem, "problems": [{"path", "problem"}]}."""
    with _LOCK:
        if not strict():
            return {"strict": False, "record": None, "problems": []}
        if _BROKEN:
            return {"strict": True, "record": _BROKEN, "problems": []}
        out, seen = [], set()
        for path, rel in _scan():
            seen.add(rel)
            state = _inspect(path, rel)[0]
            accepted = state == "ok" or (state in ("plain", "other") and rel not in _MANIFEST)
            if not accepted:
                out.append({"path": rel, "problem": _PROBLEMS[state]})
        for rel in sorted(set(_MANIFEST) - seen):
            out.append({"path": rel, "problem": _PROBLEMS["missing"]})
        return {"strict": True, "record": None, "problems": sorted(out, key=lambda d: d["path"])}


def rebaseline() -> list[dict]:
    """The owner accepts the files as they are now (call only after checking the account password). A rolled-back
    file is accepted at its version; a deleted or unencrypted one is no longer expected; a file that was altered
    or copied from another path is set aside (renamed *.rejected-<time>) and no longer expected. A record that
    was missing or damaged is started again from the files of this account. Returns what changed."""
    global _MANIFEST, _BROKEN, _COUNTER
    with _LOCK:
        if not strict():
            return []
        changes = []
        if _BROKEN:
            changes.append({"path": _manifest_rel(_TAG), "action": "integrity record started again"})
            try:
                got = _read_manifest(_KEY, _TAG)
            except ValueError:
                got = None
            _MANIFEST, _COUNTER = {}, (got[1] if got else 0)
            _BROKEN = None
            try:   # a damaged record is kept for inspection, not overwritten
                _manifest_path().replace(_manifest_path().with_name(
                    f"{_manifest_path().name}.rejected-{int(time.time())}"))
            except OSError:
                pass
        seen = set()
        for path, rel in _scan():
            seen.add(rel)
            state, version, _ = _inspect(path, rel)
            if state == "ok":
                if _MANIFEST.get(rel) != version:
                    _MANIFEST[rel] = version
            elif state == "older":
                _MANIFEST[rel] = version
                changes.append({"path": rel, "action": "older copy accepted"})
            elif state == "plain":
                if _MANIFEST.pop(rel, None) is not None:
                    changes.append({"path": rel, "action": "unencrypted file accepted; sealed on its next save"})
            elif state == "other":
                if _MANIFEST.pop(rel, None) is not None:
                    changes.append({"path": rel, "action": "left to the PC account it belongs to"})
            else:   # altered or moved: never read as this file
                aside = path.with_name(f"{path.name}.rejected-{int(time.time())}")
                path.replace(aside)
                _MANIFEST.pop(rel, None)
                changes.append({"path": rel, "action": f"set aside as {aside.name}"})
        for rel in sorted(set(_MANIFEST) - seen):
            del _MANIFEST[rel]
            changes.append({"path": rel, "action": "deletion accepted"})
        _save_manifest()
        return changes
