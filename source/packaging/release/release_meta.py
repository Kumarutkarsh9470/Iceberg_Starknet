# TUNABLE PARAMETERS
SCHEMA = "iceberg-release/1"
SIG_SUFFIX = ".sig"
PROVENANCE_TYPE = "https://slsa.dev/provenance/v1"

"""Signed release and update metadata with build provenance (roadmap 6.5).

    python packaging/release/release_meta.py keygen KEY.pem            new Ed25519 signing key (+ KEY.pem.pub); keep it offline
    python packaging/release/release_meta.py manifest DIST --version V --channel stable [--sbom S] [--audit A] [--out release.json]
    python packaging/release/release_meta.py sign release.json --key KEY.pem          -> release.json.sig
    python packaging/release/release_meta.py verify release.json --pub KEY.pem.pub [--dist DIST]

The manifest is the update metadata: every installer and artifact in DIST with its size and SHA-256, the version
and channel, the SBOM and audit report digests, and an in-toto / SLSA v1 provenance statement (source commit,
clean or dirty tree, toolchains, SOURCE_DATE_EPOCH, builder host). The signature is Ed25519 over the exact bytes of
release.json. A client (or a person) accepts an update only if `verify` passes with the public key it already holds:
the signature must check, every listed file must match its digest, and the version must not go backwards.

Nothing here holds a key: `keygen` writes it where it is told (optionally encrypted with ICEBERG_RELEASE_KEY_PASSWORD).
Never commit a private key. Code signing of the installers themselves (Authenticode, Apple notarization) needs the
publisher's certificates and is separate: see packaging/release/README.md.
"""
DESCRIPTION = "Signed release and update metadata with build provenance (roadmap 6.5)."

import argparse
import base64
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
PASSWORD_ENV = "ICEBERG_RELEASE_KEY_PASSWORD"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _cmd(args: list[str]) -> str | None:
    try:
        return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=True, timeout=60).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def provenance(files: list[dict]) -> dict:
    commit = _cmd(["git", "rev-parse", "HEAD"])
    dirty = bool(_cmd(["git", "status", "--porcelain", "--untracked-files=no"]))
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": f["name"], "digest": {"sha256": f["sha256"]}} for f in files],
        "predicateType": PROVENANCE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/iceberg/xtask@v1",
                "externalParameters": {"command": "cargo xtask all", "source_date_epoch": os.environ.get("SOURCE_DATE_EPOCH")},
                "resolvedDependencies": [{"uri": "git+local", "digest": {"gitCommit": commit or "unknown"}}],
            },
            "runDetails": {
                "builder": {"id": "local:workstation"},   # the host name is not recorded
                "metadata": {"finishedOn": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                             "sourceTreeDirty": dirty,
                             "toolchains": {"rustc": _cmd(["rustc", "--version"]), "cargo": _cmd(["cargo", "--version"]),
                                            "python": sys.version.split()[0], "platform": platform.platform()}},
            },
        },
    }


def manifest(dist: Path, version: str, channel: str, sbom: Path | None, audit: Path | None) -> dict:
    files = []
    for path in sorted(p for p in dist.rglob("*") if p.is_file()):
        rel = str(path.relative_to(dist)).replace("\\", "/")
        if rel.endswith(SIG_SUFFIX) or rel == "release.json":
            continue
        files.append({"name": rel, "size": path.stat().st_size, "sha256": sha256(path)})
    doc = {"schema": SCHEMA, "product": "iceberg", "version": version, "channel": channel,
           "released": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "files": files}
    for key, path in (("sbom", sbom), ("audit", audit)):
        if path:
            doc[key] = {"name": path.name, "sha256": sha256(path)}
            if key == "audit":
                report = json.loads(path.read_text(encoding="utf-8"))
                doc[key]["status"] = sorted({r["status"] for r in report})
    doc["provenance"] = provenance(files)
    return doc


def load_private(path: Path) -> Ed25519PrivateKey:
    password = os.environ.get(PASSWORD_ENV)
    key = serialization.load_pem_private_key(path.read_bytes(), password=password.encode() if password else None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("not an Ed25519 key")
    return key


def load_public(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise SystemExit("not an Ed25519 public key")
    return key


def verify(meta: Path, pub: Path, dist: Path | None, previous: str | None) -> list[str]:
    """Problems found (empty: the release verifies)."""
    problems = []
    sig_path = meta.with_name(meta.name + SIG_SUFFIX)
    try:
        load_public(pub).verify(base64.b64decode(sig_path.read_text().strip()), meta.read_bytes())
    except FileNotFoundError:
        return [f"no signature file {sig_path.name}"]
    except (InvalidSignature, ValueError):
        return ["signature does not verify: the metadata was changed or signed with another key"]
    doc = json.loads(meta.read_bytes())
    if doc.get("schema") != SCHEMA:
        problems.append(f"unknown schema {doc.get('schema')!r}")
    if previous and _version_key(doc.get("version", "0")) < _version_key(previous):
        problems.append(f"version {doc.get('version')} is older than {previous} (rollback refused)")
    if dist:
        for f in doc.get("files", []):
            path = dist / f["name"]
            if not path.exists():
                problems.append(f"missing {f['name']}")
            elif path.stat().st_size != f["size"] or sha256(path) != f["sha256"]:
                problems.append(f"{f['name']} does not match its digest")
    return problems


def _version_key(version: str) -> tuple:
    return tuple(int(p) if p.isdigit() else 0 for p in version.split("-")[0].split("."))


def main() -> int:
    ap = argparse.ArgumentParser(description=DESCRIPTION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen"); k.add_argument("key")
    m = sub.add_parser("manifest"); m.add_argument("dist"); m.add_argument("--version", required=True)
    m.add_argument("--channel", default="stable"); m.add_argument("--sbom"); m.add_argument("--audit"); m.add_argument("--out", default="release.json")
    s = sub.add_parser("sign"); s.add_argument("meta"); s.add_argument("--key", required=True)
    v = sub.add_parser("verify"); v.add_argument("meta"); v.add_argument("--pub", required=True)
    v.add_argument("--dist"); v.add_argument("--previous-version")
    a = ap.parse_args()
    if a.cmd == "keygen":
        key, path = Ed25519PrivateKey.generate(), Path(a.key)
        if path.exists():
            raise SystemExit(f"{path} exists: not overwritten")
        password = os.environ.get(PASSWORD_ENV)
        enc = serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc))
        Path(str(path) + ".pub").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        print(f"wrote {path} (keep offline{'' if password else '; not encrypted: set ' + PASSWORD_ENV}) and {path}.pub")
    elif a.cmd == "manifest":
        doc = manifest(Path(a.dist), a.version, a.channel, Path(a.sbom) if a.sbom else None, Path(a.audit) if a.audit else None)
        Path(a.out).write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        print(f"{a.out}: {len(doc['files'])} file(s), commit {doc['provenance']['predicate']['buildDefinition']['resolvedDependencies'][0]['digest']['gitCommit'][:12]}")
    elif a.cmd == "sign":
        meta = Path(a.meta)
        sig = load_private(Path(a.key)).sign(meta.read_bytes())
        meta.with_name(meta.name + SIG_SUFFIX).write_text(base64.b64encode(sig).decode() + "\n")
        print(f"signed {meta}")
    elif a.cmd == "verify":
        problems = verify(Path(a.meta), Path(a.pub), Path(a.dist) if a.dist else None, a.previous_version)
        for p in problems:
            print("FAIL:", p)
        if not problems:
            print("OK: signature and digests verify")
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
