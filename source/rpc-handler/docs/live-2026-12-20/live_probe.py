"""Live strict RPC Handler probe on Sepolia (read-only; nothing funded is signed).

Compares the handler's verified reads with a public reference node queried over Tor at the same block,
checks review/readiness, and checks that unreviewed, wrong-signer and mutated signed bytes are refused.
Throwaway keys only; they hold no ETH, so nothing could be included even if relayed.
"""
import json, subprocess, sys, time
from rpc import call
from eth_account import Account

REF = "https://ethereum-sepolia-rpc.publicnode.com"
OUT = sys.argv[1]
res = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "checks": []}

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

def h(m, p=None):
    try:
        return call(m, p or [])
    except Exception as e:  # noqa: BLE001
        return {"error": {"message": f"transport: {e}"}}

def check(name, ok, **detail):
    res["checks"].append({"name": name, "ok": bool(ok), **detail})
    print(("PASS " if ok else "FAIL ") + name, json.dumps(detail)[:300], flush=True)

check("eth_chainId", h("eth_chainId").get("result") == hex(11155111), got=h("eth_chainId"))

# Pick a recent plain ETH transfer (type 2, empty input) to find an EOA sender and recipient.
head = int(h("eth_blockNumber")["result"], 16)
pair = None
for n in range(head, head - 40, -1):
    blk = ref("eth_getBlockByNumber", [hex(n), True]).get("result") or {}
    for tx in blk.get("transactions", []):
        if tx.get("type") == "0x2" and tx.get("input") == "0x" and tx.get("to") and int(tx["value"], 16) > 0:
            pair = (tx["from"], tx["to"]); break
    if pair: break
check("found a recent plain transfer to use as sender/recipient", pair is not None, pair=pair)
sender, recipient = pair

# Differential reads at the handler's served block.
blk = h("eth_blockNumber")["result"]
diffs = []
for addr in [sender, recipient, "0x7f02C3E3c98b133055B8B348B2Ac625669Ed295D"]:
    for m in ["eth_getBalance", "eth_getTransactionCount", "eth_getCode"]:
        a, b = h(m, [addr, blk]), ref(m, [addr, blk])
        diffs.append({"m": m, "addr": addr, "block": blk, "handler": a.get("result", a.get("error")), "ref": b.get("result", b.get("error"))})
same = [d for d in diffs if d["handler"] == d["ref"]]
check("reads equal reference node at same block", len(same) == len(diffs), matched=len(same), total=len(diffs),
      differing=[d for d in diffs if d["handler"] != d["ref"]])

# eth_call with local execution (WETH9 on Sepolia: totalSupply()).
WETH = "0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14"
call_args = [{"to": WETH, "data": "0x18160ddd"}, blk]
a, b = h("eth_call", call_args), ref("eth_call", call_args)
check("eth_call (local execution) equals reference", a.get("result") == b.get("result"), handler=a, ref=b.get("result"))

# Readiness and review of a plain transfer (no signing of a funded key).
_n = h("eth_getTransactionCount", [sender, "latest"])
nonce = int(_n["result"], 16) if "result" in _n else int(ref("eth_getTransactionCount", [sender, "latest"])["result"], 16)
res["nonce_source"] = "handler" if "result" in _n else "reference (handler: %s)" % json.dumps(_n.get("error"))
_t = h("eth_maxPriorityFeePerGas"); tip = int(_t["result"], 16) if "result" in _t else 10**9
base = int((h("eth_getBlockByNumber", ["latest", False]).get("result") or ref("eth_getBlockByNumber", ["latest", False])["result"])["baseFeePerGas"], 16)
draft = {"chainId": hex(11155111), "nonce": hex(nonce), "gas": hex(21000), "maxFeePerGas": hex(2 * base + tip),
         "maxPriorityFeePerGas": hex(tip), "to": recipient, "value": hex(1), "accessList": [], "input": "0x"}
r = h("crawler_operationReadiness", [sender, draft])
check("readiness of an EOA transfer is ready", (r.get("result") or {}).get("state") == "ready", reply=r)
rv = h("crawler_prepareOperation", [sender, draft])
rr = rv.get("result") or {}
check("review of an EOA transfer issued (eth_transfer_v1)", rr.get("operation") == "eth_transfer_v1",
      operation=rr.get("operation"), keys=sorted(rr)[:20], gas=rr.get("gas"), err=rv.get("error"))

bad = dict(draft, to=WETH, input="0x18160ddd", value="0x0", gas=hex(60000))
r = h("crawler_operationReadiness", [sender, bad])
check("contract target outside the registry is unsupported", (r.get("result") or {}).get("state") == "unsupported", reply=r)
r = h("crawler_prepareOperation", [sender, bad])
check("review refused for unsupported scope", "unsupported_scope" in json.dumps(r), reply=r)

# Raw-submission guard: throwaway, unfunded keys only.
k = Account.create()
own = dict(draft, nonce=hex(0), to=recipient)
own_tx = {"type": 2, "chainId": 11155111, "nonce": 0, "gas": 21000, "maxFeePerGas": 2 * base + tip,
          "maxPriorityFeePerGas": tip, "to": Account.create().address, "value": 1, "accessList": [], "data": b""}
raw = "0x" + k.sign_transaction(own_tx).raw_transaction.hex().removeprefix("0x")
r = h("eth_sendRawTransaction", [raw])
check("unreviewed signed bytes refused", "error" in r, reply=r)

# Review the throwaway key's draft, then submit bytes signed by a different key, and mutated bytes.
d2 = {"chainId": hex(11155111), "nonce": hex(0), "gas": hex(21000), "maxFeePerGas": hex(own_tx["maxFeePerGas"]),
      "maxPriorityFeePerGas": hex(tip), "to": own_tx["to"], "value": hex(1), "accessList": [], "input": "0x"}
rv2 = h("crawler_prepareOperation", [k.address, d2])
res["throwaway_review"] = rv2
other = Account.create()
raw_wrong = "0x" + other.sign_transaction(own_tx).raw_transaction.hex().removeprefix("0x")
r = h("eth_sendRawTransaction", [raw_wrong])
check("wrong-signer bytes refused", "error" in r, reply=r)
raw_mut = "0x" + k.sign_transaction(dict(own_tx, value=2)).raw_transaction.hex().removeprefix("0x")
r = h("eth_sendRawTransaction", [raw_mut])
check("mutated (value changed) bytes refused", "error" in r, reply=r)

st = h("crawler_rpcStatus")["result"]
eg = st["egress"]
check("no direct requests (all HTTP egress over Tor)", eg.get("direct_requests") == 0 and eg.get("direct_provider_requests") == 0
      and eg.get("mode") == "tor", egress=eg)
br = st["broadcast"]
check("nothing broadcast", br.get("announced") == 0 and br.get("bodies_pulled") == 0 and br.get("direct_broadcasts") == 0, broadcast=br)
res["strict_operations"] = h("crawler_strictOperations")
res["relay"] = h("crawler_relayTransactions")
res["availability"] = h("crawler_availability").get("result")
res["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
json.dump(res, open(OUT, "w"), indent=1)
print("passed", sum(c["ok"] for c in res["checks"]), "of", len(res["checks"]))
