"""Roadmap 6.5: SBOM, signed release metadata with provenance (packaging/release/)."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

RELEASE = Path(__file__).resolve().parents[2] / "source" / "packaging" / "release"


def _load(name):
    spec = importlib.util.spec_from_file_location(f"release_{name}", RELEASE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


meta = _load("release_meta")
sbom = _load("sbom")


def _release(tmp_path, monkeypatch, version="3.1.0"):
    monkeypatch.delenv(meta.PASSWORD_ENV, raising=False)
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "Iceberg-setup.exe").write_bytes(b"installer bytes")
    (dist / "sbom.cdx.json").write_text("{}")
    key = tmp_path / "release.pem"
    monkeypatch.setattr(sys, "argv", ["x", "keygen", str(key)])
    assert meta.main() == 0
    out = tmp_path / "release.json"
    monkeypatch.setattr(sys, "argv", ["x", "manifest", str(dist), "--version", version, "--sbom", str(dist / "sbom.cdx.json"), "--out", str(out)])
    assert meta.main() == 0
    monkeypatch.setattr(sys, "argv", ["x", "sign", str(out), "--key", str(key)])
    assert meta.main() == 0
    return dist, key, out


def test_signed_release_verifies_and_carries_provenance(tmp_path, monkeypatch):
    dist, key, out = _release(tmp_path, monkeypatch)
    assert meta.verify(out, Path(str(key) + ".pub"), dist, previous="3.0.0") == []
    doc = json.loads(out.read_text())
    assert {f["name"] for f in doc["files"]} == {"Iceberg-setup.exe", "sbom.cdx.json"}
    statement = doc["provenance"]
    assert statement["predicateType"] == meta.PROVENANCE_TYPE
    assert statement["subject"][0]["digest"]["sha256"] == doc["files"][0]["sha256"]
    assert "sourceTreeDirty" in statement["predicate"]["runDetails"]["metadata"]


def test_tampered_installer_metadata_wrong_key_and_rollback_fail(tmp_path, monkeypatch):
    dist, key, out = _release(tmp_path, monkeypatch)
    pub = Path(str(key) + ".pub")
    (dist / "Iceberg-setup.exe").write_bytes(b"installer bytes, patched")
    assert any("does not match" in p for p in meta.verify(out, pub, dist, None))
    (dist / "Iceberg-setup.exe").write_bytes(b"installer bytes")
    assert meta.verify(out, pub, dist, previous="3.2.0") == ["version 3.1.0 is older than 3.2.0 (rollback refused)"]
    other = tmp_path / "other.pem"
    monkeypatch.setattr(sys, "argv", ["x", "keygen", str(other)])
    meta.main()
    assert "signature does not verify" in meta.verify(out, Path(str(other) + ".pub"), dist, None)[0]
    out.write_text(out.read_text().replace('"3.1.0"', '"9.9.9"'))
    assert "signature does not verify" in meta.verify(out, pub, dist, None)[0]


def test_keygen_never_overwrites(tmp_path, monkeypatch):
    key = tmp_path / "k.pem"
    key.write_text("existing")
    monkeypatch.setattr(sys, "argv", ["x", "keygen", str(key)])
    with pytest.raises(SystemExit):
        meta.main()
    assert key.read_text() == "existing"


def test_sbom_lists_python_and_rust_dependencies_from_the_locks():
    bom = sbom.build()
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    purls = {c.get("purl", "").split("/")[0] for c in bom["components"]}
    assert {"pkg:pypi", "pkg:cargo"} <= purls and "pkg:npm" not in purls   # the app ships no Node package
    cargo = [c for c in bom["components"] if c.get("purl", "").startswith("pkg:cargo/iced@")]
    assert cargo, "the app's Rust dependencies are listed"
    pinned = [c for c in bom["components"] if c.get("purl", "").startswith("pkg:cargo/") and c.get("hashes")]
    assert pinned and all(len(c["hashes"][0]["content"]) == 64 for c in pinned)
