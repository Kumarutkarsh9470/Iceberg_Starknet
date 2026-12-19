"""Test host for sim_devices.mjs --engine-signer: runs the iceberg engine's cloud key signer (iceberg_engine/cloud_signer.py,
loaded by path so the rest of the engine does not start) with throwaway test keys, as the app does for its wallets.

stdin, first line: [{"gas": "0x<key>", "relay": "0x<key>"}, ...] (one ticket per device).
stdout, one line:  [{"url", "token", "addresses": {"gas", "relay"}}, ...]
Then it keeps serving until stdin closes, and wipes the tickets."""

import importlib.util
import json
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"      # source/src: policy_wallet and iceberg_engine


def _signer_module():
    sys.path.insert(0, str(SRC))
    spec = importlib.util.spec_from_file_location("cloud_signer", SRC / "iceberg_engine" / "cloud_signer.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> None:
    cloud_signer = _signer_module()
    wanted = json.loads(sys.stdin.readline())
    signer = cloud_signer.Signer()
    out = []
    for keys in wanted:
        t = signer.open({k: bytes.fromhex(v.removeprefix("0x")) for k, v in keys.items()})
        out.append({"url": t["url"], "token": t["token"], "addresses": t["addresses"]})
    print(json.dumps(out), flush=True)
    sys.stdin.read()      # until the harness closes it
    for t in out:
        print(json.dumps({"closed": signer.close(t["token"])}), file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
