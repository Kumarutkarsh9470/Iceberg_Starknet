import json, subprocess
REF = "https://ethereum-sepolia-rpc.publicnode.com"
def ref(m, p):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p})
    for _ in range(3):
        try:
            out = subprocess.run(["curl", "-s", "--max-time", "40", "--socks5-hostname", "127.0.0.1:9150",
                                  "-H", "Content-Type: application/json", "-d", body, REF],
                                 capture_output=True, text=True, timeout=60).stdout
            return json.loads(out)
        except Exception as e:  # noqa: BLE001
            err = str(e)
    return {"error": {"message": "reference unreachable: " + err}}

