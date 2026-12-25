# TUNABLE PARAMETERS
SCARB_VERSION = "2.22.0"           # must match Scarb.toml's starknet / cairo pins; `scarb --version` is checked first
PACKAGE = "iceberg_account"        # Scarb.toml [package] name
CONTRACT = "IcebergAccount"        # the contract the app deploys
SOURCES = ("Scarb.toml", "Scarb.lock", "src/*.cairo")   # everything the build reads from this folder

"""Write the IcebergAccount build the app deploys from: contracts-starknet/artifacts/.

    python contracts-starknet/build_artifact.py              runs `scarb build` here (scarb SCARB_VERSION on PATH)
    python contracts-starknet/build_artifact.py TARGET_DEV   uses a build already made: the folder scarb wrote
                                                             (target/dev, or $SCARB_TARGET_DIR/dev)

The app never compiles. It derives the class hash from artifacts/IcebergAccount.contract_class.json (the Sierra
class, without its debug info: that part names the build folder's statements, is not covered by the class hash, and
would make the file differ between two otherwise identical builds) and deploys that class through the Universal
Deployer (src/starknet_wallet/owner.py). The class must already be declared on the network; the compiled CASM
(artifacts/IcebergAccount.compiled_contract_class.json) is shipped for that declaration.

artifacts/IcebergAccount.json records the source hashes, the scarb version and the class hash.
tests/unit/test_starknet/test_contract_artifact.py fails while a source differs from what was built, or the shipped
class does not hash to the recorded value, so a stale build cannot ship. Anyone can rebuild with the pinned scarb and
compare the class hash.
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "artifacts"


def source_hashes() -> dict:
    """sha256 of each source's text with "\\n" line ends (a checkout with CRLF line ends hashes the same)."""
    files = sorted({p for pattern in SOURCES for p in HERE.glob(pattern)})
    return {p.relative_to(HERE).as_posix(): hashlib.sha256(p.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
            for p in files}


def class_hash(sierra_text: str) -> int:
    from starknet_py.common import create_sierra_compiled_contract
    from starknet_py.hash.sierra_class_hash import compute_sierra_class_hash
    return compute_sierra_class_hash(create_sierra_compiled_contract(sierra_text))


def main(target_dev: Path | None) -> None:
    if target_dev is None:
        version = subprocess.run(["scarb", "--version"], capture_output=True, text=True, check=True).stdout.split()
        if version[:2] != ["scarb", SCARB_VERSION]:
            sys.exit(f"scarb {SCARB_VERSION} is needed, found {' '.join(version[:2])}; refusing to build")
        subprocess.run(["scarb", "build"], cwd=HERE, check=True)
        target_dev = HERE / "target" / "dev"
    sierra_raw = json.loads((target_dev / f"{PACKAGE}_{CONTRACT}.contract_class.json").read_text(encoding="utf-8"))
    casm_text = (target_dev / f"{PACKAGE}_{CONTRACT}.compiled_contract_class.json").read_text(encoding="utf-8")
    sierra_raw.pop("sierra_program_debug_info", None)
    sierra_text = json.dumps(sierra_raw, separators=(",", ":")) + "\n"
    digest = class_hash(sierra_text)
    if digest != class_hash((target_dev / f"{PACKAGE}_{CONTRACT}.contract_class.json").read_text(encoding="utf-8")):
        sys.exit("dropping the debug info changed the class hash; refusing to write")
    OUT.mkdir(exist_ok=True)
    (OUT / f"{CONTRACT}.contract_class.json").write_text(sierra_text, encoding="utf-8", newline="\n")
    (OUT / f"{CONTRACT}.compiled_contract_class.json").write_text(casm_text, encoding="utf-8", newline="\n")
    manifest = {
        "contract": CONTRACT,
        "package": PACKAGE,
        "scarb": SCARB_VERSION,
        "sources": source_hashes(),
        "class_hash": f"0x{digest:064x}",
        "sierra": f"artifacts/{CONTRACT}.contract_class.json",
        "casm": f"artifacts/{CONTRACT}.compiled_contract_class.json",
        "casm_sha256": hashlib.sha256(casm_text.encode("utf-8")).hexdigest(),
    }
    (OUT / f"{CONTRACT}.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{CONTRACT}: class 0x{digest:064x} -> contracts-starknet/artifacts/")


if __name__ == "__main__":
    if len(sys.argv) > 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]) if len(sys.argv) == 2 else None)
