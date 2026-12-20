import json, sys, urllib.request
def call(m, p=None, url="http://127.0.0.1:8000/rpc", timeout=60):
    req = urllib.request.Request(url, json.dumps({"jsonrpc":"2.0","id":1,"method":m,"params":p or []}).encode(), {"Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r: return json.loads(r.read())
if __name__ == "__main__":
    print(json.dumps(call(sys.argv[1], json.loads(sys.argv[2]) if len(sys.argv) > 2 else []), indent=1)[:4000])
