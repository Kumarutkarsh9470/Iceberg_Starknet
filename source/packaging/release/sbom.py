# TUNABLE PARAMETERS
PY_LOCKS = ["requirements.lock", "requirements-unicode.lock"]   # pinned Python dependencies shipped with the engine
CARGO_LOCKS = ["Cargo.lock", "rpc-handler/Cargo.lock", "unlinkable_api/Cargo.lock"]
NPM_LOCKS = ["wallet/package-lock.json", "unlinkable_api/circuits/package-lock.json", "unlinkable_api/member/package-lock.json"]
MODELS = {"Llama-Prompt-Guard-2-86M": "models/Llama-Prompt-Guard-2-86M/model.safetensors"}   # local weights, hashed if present

"""Software bill of materials (roadmap 6.5): every pinned dependency of the shipped parts, as CycloneDX 1.5 JSON.

    python packaging/release/sbom.py [--out dist/sbom.cdx.json]        (run from source/)

It reads only the lock files in the checkout (no network, no external tool), so the result describes exactly what
`cargo xtask` and the Python lock install. Components carry a package URL (purl) and, where the lock records one,
the registry checksum. Local workspace crates and path dependencies are listed with no checksum.
"""
DESCRIPTION = "Software bill of materials (CycloneDX 1.5) from the lock files (roadmap 6.5)."

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def python_components(lock: Path) -> list[dict]:
    out = []
    for line in lock.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)==([^\s;\\]+)", line.strip())
        if m:
            name = re.sub(r"\[.*\]", "", m.group(1)).lower()
            out.append({"type": "library", "name": name, "version": m.group(2),
                        "purl": f"pkg:pypi/{name}@{m.group(2)}", "properties": [{"name": "iceberg:lock", "value": lock.name}]})
    return out


def cargo_components(lock: Path) -> list[dict]:
    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    out = []
    for pkg in data.get("package", []):
        comp = {"type": "library", "name": pkg["name"], "version": pkg["version"],
                "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
                "properties": [{"name": "iceberg:lock", "value": str(lock.relative_to(ROOT)).replace("\\", "/")}]}
        source = pkg.get("source", "")
        if pkg.get("checksum"):
            comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
        if source.startswith("git+"):
            comp["externalReferences"] = [{"type": "vcs", "url": source[4:]}]
        elif not source:
            comp["properties"].append({"name": "iceberg:local", "value": "true"})
        out.append(comp)
    return out


def npm_components(lock: Path) -> list[dict]:
    data = json.loads(lock.read_text(encoding="utf-8"))
    out = []
    for path, pkg in (data.get("packages") or {}).items():
        if not path or "version" not in pkg:
            continue
        name = pkg.get("name") or path.split("node_modules/")[-1]
        comp = {"type": "library", "name": name, "version": pkg["version"],
                "purl": f"pkg:npm/{name.replace('@', '%40')}@{pkg['version']}",
                "properties": [{"name": "iceberg:lock", "value": str(lock.relative_to(ROOT)).replace("\\", "/")}]}
        if pkg.get("dev"):
            comp["scope"] = "excluded"
        integrity = pkg.get("integrity", "")
        if integrity.startswith("sha512-"):
            import base64
            comp["hashes"] = [{"alg": "SHA-512", "content": base64.b64decode(integrity[7:]).hex()}]
        out.append(comp)
    return out


def model_components() -> list[dict]:
    out = []
    for name, rel in MODELS.items():
        path = ROOT / rel
        comp = {"type": "machine-learning-model", "name": name}
        if path.exists():
            h = hashlib.sha256()
            with path.open("rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            comp["hashes"] = [{"alg": "SHA-256", "content": h.hexdigest()}]
        out.append(comp)
    return out


def git_commit() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def build() -> dict:
    components = []
    for rel in PY_LOCKS:
        if (ROOT / rel).exists():
            components += python_components(ROOT / rel)
    for rel in CARGO_LOCKS:
        if (ROOT / rel).exists():
            components += cargo_components(ROOT / rel)
    for rel in NPM_LOCKS:
        if (ROOT / rel).exists():
            components += npm_components(ROOT / rel)
    components += model_components()
    seen, unique = set(), []
    for c in components:
        key = (c.get("purl") or c["name"], c.get("version"))
        if key not in seen:
            seen.add(key)
            c["bom-ref"] = f"{c.get('purl') or c['name']}"
            unique.append(c)
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    commit = git_commit()
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "component": {"type": "application", "name": "iceberg", "version": version,
                                   "properties": [{"name": "iceberg:git-commit", "value": commit or "unknown"}]},
                     "tools": [{"name": "iceberg packaging/release/sbom.py"}]},
        "components": unique,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=DESCRIPTION)
    ap.add_argument("--out", default="dist/sbom.cdx.json")
    args = ap.parse_args()
    bom = build()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=1, sort_keys=False) + "\n", encoding="utf-8")
    kinds = {}
    for c in bom["components"]:
        k = (c.get("purl") or "model:").split("/")[0]
        kinds[k] = kinds.get(k, 0) + 1
    print(f"{out}: {len(bom['components'])} components {kinds}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
