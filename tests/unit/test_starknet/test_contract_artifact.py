"""The app deploys the committed IcebergAccount build (source/contracts-starknet/artifacts) and never compiles. These
checks fail when a contract source changes without the build being remade (python contracts-starknet/build_artifact.py),
or when the shipped class does not hash to the recorded class hash."""
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("starknet_py")

ROOT = Path(__file__).resolve().parents[3] / "source" / "contracts-starknet"
MANIFEST = json.loads((ROOT / "artifacts" / "IcebergAccount.json").read_text(encoding="utf-8"))


def test_every_source_of_the_build_is_recorded_and_unchanged():
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_artifact", ROOT / "build_artifact.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    assert build.source_hashes() == MANIFEST["sources"], (
        "a contract source changed: rebuild with `python contracts-starknet/build_artifact.py` (scarb "
        f"{MANIFEST['scarb']})")
    assert set(MANIFEST["sources"]) >= {"Scarb.toml", "Scarb.lock", "src/account.cairo", "src/interfaces.cairo"}
    assert f'starknet = "{MANIFEST["scarb"]}"' in (ROOT / "Scarb.toml").read_text(encoding="utf-8")


def test_the_shipped_class_hashes_to_the_recorded_class_hash():
    from starknet_py.common import create_sierra_compiled_contract
    from starknet_py.hash.sierra_class_hash import compute_sierra_class_hash
    sierra = (ROOT / MANIFEST["sierra"]).read_text(encoding="utf-8")
    assert "sierra_program_debug_info" not in json.loads(sierra)       # stripped: not hashed, differs per build folder
    assert f"0x{compute_sierra_class_hash(create_sierra_compiled_contract(sierra)):064x}" == MANIFEST["class_hash"]
    casm = (ROOT / MANIFEST["casm"]).read_text(encoding="utf-8")
    assert hashlib.sha256(casm.encode("utf-8")).hexdigest() == MANIFEST["casm_sha256"]


def test_the_engine_deploys_the_shipped_class():
    from starknet_wallet import owner
    owner.account_class.cache_clear()
    class_hash, abi = owner.account_class()
    assert f"0x{class_hash:064x}" == MANIFEST["class_hash"]
    ctor = next(e for e in abi if e.get("type") == "constructor")
    assert [i["name"] for i in ctor["inputs"]] == ["owner", "guardian", "session_key", "session_expiry", "recipients",
                                                  "tokens", "fee_per_tx", "fee_daily"]
