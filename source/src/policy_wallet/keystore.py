"""Encrypted session key.

    AES key   = scrypt(password, salt)            (salt: 32 random bytes, stored)
    file      = AES-256-GCM(AES key, iv).encrypt(session private key)   (iv: 12 random bytes, stored)
    AAD       = the session address (lowercase), so the file cannot be relabelled for another address

Neither the password nor a hash of it is stored. A wrong password fails the GCM tag check.
The signer decrypts on EVERY approval and drops the key straight after signing.
Python cannot reliably wipe memory (str/bytes are immutable); dropping references is best-effort.
"""

# TUNABLE PARAMETERS
SALT_BYTES = 32
IV_BYTES = 12
# (scrypt cost parameters live in config.py: SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_MAXMEM)

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from Crypto.Cipher import AES

from .config import SCRYPT_MAXMEM, SCRYPT_N, SCRYPT_P, SCRYPT_R


class KeystoreError(Exception):
    pass


@dataclass(frozen=True)
class Keystore:
    address: str        # checksummed session address (public)
    raw: dict           # the file contents (public: encrypted)

    @classmethod
    def load(cls, path: Path) -> "Keystore":
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise KeystoreError(f"cannot read keystore {path}: {type(e).__name__}") from None
        need = {"version", "address", "kdf", "kdfparams", "cipher", "iv", "tag", "ciphertext"}
        if not isinstance(raw, dict) or not need <= raw.keys() or raw["version"] != 1 \
                or raw["kdf"] != "scrypt" or raw["cipher"] != "aes-256-gcm":
            raise KeystoreError("unsupported or damaged keystore file")
        if "unlock" in raw:     # a second unlock factor (an older build's phone unlock): not supported here
            raise KeystoreError("unsupported or damaged keystore file")
        return cls(address=raw["address"], raw=raw)


def _derive(password: str, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen, maxmem=SCRYPT_MAXMEM)


def encrypt_key(private_key: bytes, password: str, address: str) -> dict:
    if len(private_key) != 32:
        raise KeystoreError("a private key is 32 bytes")
    salt, iv = secrets.token_bytes(SALT_BYTES), secrets.token_bytes(IV_BYTES)
    key = _derive(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, 32)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(address.lower().encode())
    ct, tag = cipher.encrypt_and_digest(private_key)
    return {
        "version": 1, "address": address, "kdf": "scrypt",
        "kdfparams": {"N": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "dkLen": 32, "salt": salt.hex()},
        "cipher": "aes-256-gcm", "iv": iv.hex(), "tag": tag.hex(), "ciphertext": ct.hex(),
    }


def decrypt_key(ks: Keystore, password: str) -> bytes:
    """Returns the 32-byte private key, or raises KeystoreError (wrong password or tampered file)."""
    f = ks.raw
    try:
        p = f["kdfparams"]
        key = _derive(password, bytes.fromhex(p["salt"]), int(p["N"]), int(p["r"]), int(p["p"]), int(p["dkLen"]))
        cipher = AES.new(key, AES.MODE_GCM, nonce=bytes.fromhex(f["iv"]))
        cipher.update(f["address"].lower().encode())
        return cipher.decrypt_and_verify(bytes.fromhex(f["ciphertext"]), bytes.fromhex(f["tag"]))
    except (ValueError, KeyError, TypeError, KeystoreError):
        raise KeystoreError("wrong password or damaged keystore") from None


def write_new(path: Path, data: dict) -> None:
    """Create the keystore; never overwrite an existing one (that would lose the funded session key)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
