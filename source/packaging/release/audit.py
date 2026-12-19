# TUNABLE PARAMETERS
PY_LOCKS = ["requirements.lock", "requirements-unicode.lock"]
CARGO_LOCKS = ["Cargo.lock", "rpc-handler/Cargo.lock", "unlinkable_api/Cargo.lock"]
NPM_DIRS = ["wallet", "unlinkable_api/circuits", "unlinkable_api/member"]
TIMEOUT_S = 900

"""Dependency vulnerability scan (roadmap 6.5) over every lock file of the shipped parts.

    python packaging/release/audit.py [--out dist/audit.json] [--allow-missing-tools]     (run from source/)

Runs, when installed: `pip-audit` (PyPI advisories, OSV) on the Python locks, `cargo audit` (RustSec) on each
Cargo.lock, and `npm audit --omit=dev` in each Node package. Each tool fetches its advisory database over the network
and sends only package names and versions. Exit 1 if any tool reports a vulnerability, or if a tool is missing
(unless --allow-missing-tools, where a missing tool is reported as "not run", never as clean).
"""
DESCRIPTION = "Dependency vulnerability scan over every lock file (roadmap 6.5)."

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run(cmd: list[str], cwd: Path) -> tuple[int, str, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT_S)
    return p.returncode, p.stdout, p.stderr


def pip_audit(lock: Path) -> dict:
    exe = shutil.which("pip-audit")
    if not exe:
        return {"tool": "pip-audit", "target": lock.name, "status": "not_run", "why": "pip-audit not installed"}
    code, out, err = run([exe, "-r", str(lock), "--format", "json", "--progress-spinner", "off", "--no-deps",
                          "--disable-pip"], ROOT)
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {"tool": "pip-audit", "target": lock.name, "status": "error", "why": (err or out)[-800:]}
    vulns = [{"package": d["name"], "version": d["version"], "id": v["id"], "fix": v.get("fix_versions")}
             for d in data.get("dependencies", []) for v in d.get("vulns", [])]
    return {"tool": "pip-audit", "target": lock.name, "status": "vulnerable" if vulns else "clean",
            "packages": len(data.get("dependencies", [])), "findings": vulns}


def cargo_audit(lock: Path) -> dict:
    exe = shutil.which("cargo-audit")
    rel = str(lock.relative_to(ROOT)).replace("\\", "/")
    if not exe:
        return {"tool": "cargo-audit", "target": rel, "status": "not_run", "why": "cargo-audit not installed (cargo install cargo-audit --locked)"}
    code, out, err = run([exe, "audit", "--json", "--file", str(lock)], ROOT)
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {"tool": "cargo-audit", "target": rel, "status": "error", "why": (err or out)[-800:]}
    vulns = [{"package": v["package"]["name"], "version": v["package"]["version"], "id": v["advisory"]["id"],
              "title": v["advisory"]["title"], "fix": v.get("versions", {}).get("patched")}
             for v in data.get("vulnerabilities", {}).get("list", [])]
    warnings = {kind: len(items) for kind, items in (data.get("warnings") or {}).items() if items}
    return {"tool": "cargo-audit", "target": rel, "status": "vulnerable" if vulns else "clean",
            "packages": data.get("lockfile", {}).get("dependency-count"), "findings": vulns, "warnings": warnings}


def npm_audit(directory: Path) -> dict:
    exe = shutil.which("npm")
    rel = str(directory.relative_to(ROOT)).replace("\\", "/")
    if not exe:
        return {"tool": "npm audit", "target": rel, "status": "not_run", "why": "npm not installed"}
    code, out, err = run([exe, "audit", "--omit=dev", "--json", "--package-lock-only"], directory)
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {"tool": "npm audit", "target": rel, "status": "error", "why": (err or out)[-800:]}
    counts = data.get("metadata", {}).get("vulnerabilities", {})
    findings = [{"package": name, "severity": v.get("severity"), "via": [x if isinstance(x, str) else x.get("title") for x in v.get("via", [])]}
                for name, v in (data.get("vulnerabilities") or {}).items()]
    return {"tool": "npm audit", "target": rel, "status": "vulnerable" if findings else "clean",
            "counts": counts, "findings": findings}


def main() -> int:
    ap = argparse.ArgumentParser(description=DESCRIPTION)
    ap.add_argument("--out", default="dist/audit.json")
    ap.add_argument("--allow-missing-tools", action="store_true")
    args = ap.parse_args()
    results = [pip_audit(ROOT / p) for p in PY_LOCKS if (ROOT / p).exists()]
    results += [cargo_audit(ROOT / p) for p in CARGO_LOCKS if (ROOT / p).exists()]
    results += [npm_audit(ROOT / d) for d in NPM_DIRS if (ROOT / d / "package-lock.json").exists()]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    bad = False
    for r in results:
        n = len(r.get("findings", []))
        print(f"{r['tool']:12} {r['target']:40} {r['status']:10} {n} finding(s)" + (f"  ({r['why']})" if r.get("why") else ""))
        bad |= r["status"] in ("vulnerable", "error") or (r["status"] == "not_run" and not args.allow_missing_tools)
    print(f"report: {out}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
