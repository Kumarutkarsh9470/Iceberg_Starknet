import json, sys, time
from live_probe_ref import ref
from rpc import call
out = {"rounds": []}; tot = same = err = 0
for rnd in range(5):
    head = int(call("eth_blockNumber")["result"], 16)
    blk = ref("eth_getBlockByNumber", [hex(head - 3), True]).get("result") or {}
    addrs = []
    for tx in blk.get("transactions", []):
        for a in (tx.get("from"), tx.get("to")):
            if a and a not in addrs: addrs.append(a)
    addrs = addrs[:6]
    bn = call("eth_blockNumber")["result"]
    for a in addrs:
        for m in ["eth_getBalance", "eth_getTransactionCount", "eth_getCode"]:
            x = call(m, [a, bn]); y = ref(m, [a, bn]); tot += 1
            if "error" in x: err += 1; out["rounds"].append({"m": m, "a": a, "bn": bn, "handler_error": x["error"]})
            elif x["result"] == y.get("result"): same += 1
            else: out["rounds"].append({"m": m, "a": a, "bn": bn, "handler": x["result"], "ref": y})
    print(time.strftime("%H:%M:%S"), "round", rnd, "total", tot, "same", same, "handler_errors", err, flush=True)
    time.sleep(60)
out.update(total=tot, same=same, handler_errors=err)
json.dump(out, open(sys.argv[1], "w"), indent=1)
