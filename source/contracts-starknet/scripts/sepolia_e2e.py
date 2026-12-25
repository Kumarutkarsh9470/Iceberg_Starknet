"""Iceberg on Starknet Sepolia, end to end, through the engine's own ops, with a throwaway owner account.

What runs, in order (each step's transaction hashes and answers are written to the results file):

 1. the owner account (an OpenZeppelin account whose key is in --owner-file) is deployed if it is not yet
 2. the owner logs in to the engine: the login page's SNIP-12 typed data is signed with the owner key and the engine
    asks the owner's account contract whether the signature is its own (auth.admin.begin / auth.admin.wait)
 3. the IcebergAccount class (the shipped build, source/contracts-starknet/artifacts) is declared if Sepolia lacks it
 4. a wallet is created (admin.create) and its IcebergAccount deployed and funded in one owner transaction through
    the owner page (admin.chain.begin deploy), with bob on the allowlist
 5. the session logs in (pw.login) and a request typed by the user, "please pay bob 0.05 STRK", runs through the
    whole pipeline (run: Prompt Guard, the local planner, the verifier, Cedar) and is approved and signed (pw.approve)
 6. the account refuses on its own: raw session-key transactions (the key decrypted from the wallet's keystore, as an
    attacker holding it would) to an address not on the allowlist and over the per-payment limit are rejected by
    __validate__; the RPC refuses them, nothing is included and no fee is paid
 7. admin.chain.verify: the account's settings and balances read with a storage proof, the block linked back through
    its parents to the block whose state Ethereum Sepolia accepted (read from the Starknet core contract)
 8. the owner pauses the account through the owner page; a session payment is then refused by the account

    python source/contracts-starknet/scripts/sepolia_e2e.py --owner-file DIR/account.json [--rpc URL] [--out FILE]

--owner-file holds the throwaway account (address, class_hash, salt, public_key, private_key). It must live outside
the repository and hold nothing of value: it is a testnet key. The engine's data folder (--work, default: a folder
next to the owner file) gets the wallet's encrypted session key. The local planner must be running (Ollama; set
ICEBERG_PLANNER_HOST, and ICEBERG_QLLM_HOST on its own server, when they are not on the default ports, written as
http://127.0.0.1:PORT: without the scheme the quarantine check sees one shared server and refuses every
extraction). Sends requests to the --rpc and --l1-rpc providers only.
"""
import argparse
import asyncio
import http.client
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

# Tunable parameters
STARKNET_RPC = "https://starknet-sepolia-rpc.publicnode.com"
ETHEREUM_RPC = "https://ethereum-sepolia-rpc.publicnode.com"
FUND_STRK = "3"                  # STRK the deployment moves into the new account
PER_TX, DAILY = "1", "2"         # STRK session limits
FEE_PER_TX, FEE_DAILY = "0.5", "2"
PAY = "0.05"                     # the session payment to bob
SETTLE_TIMEOUT = 600             # seconds an owner action may take to settle on Sepolia

ROOT = Path(__file__).resolve().parents[3]
ARTIFACTS = ROOT / "source" / "contracts-starknet" / "artifacts"
sys.path.insert(0, str(ROOT / "source" / "src"))
UNIT = 10 ** 18


def page_data(url: str) -> dict:
    """GET the owner or login page like a browser; the data its script reads."""
    u = urlsplit(url)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
    c.request("GET", u.path, headers={"Host": f"{u.hostname}:{u.port}"})
    r = c.getresponse()
    page = r.read().decode()
    if r.status != 200:
        raise RuntimeError(f"page {r.status}: {page[:200]}")
    return json.loads(page.split("const A = ", 1)[1].split(";\n", 1)[0])


def report(url: str, body: dict) -> None:
    """POST to the page's report URL with the page's own Origin, as its script does."""
    u = urlsplit(url)
    host = f"{u.hostname}:{u.port}"
    data = json.dumps(body)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
    c.request("POST", u.path + "/report", data, {"Host": host, "Origin": f"http://{host}",
                                                 "Content-Type": "application/json", "Content-Length": str(len(data))})
    r = c.getresponse()
    if r.status != 200:
        raise RuntimeError(f"report {r.status}: {r.read()[:200]!r}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--owner-file", type=Path, required=True)
    ap.add_argument("--rpc", default=STARKNET_RPC)
    ap.add_argument("--l1-rpc", default=ETHEREUM_RPC)
    ap.add_argument("--work", type=Path, default=None)
    ap.add_argument("--bob", default=None, help="the allowed recipient (default: a new random address)")
    ap.add_argument("--out", type=Path, default=ROOT / "source" / "contracts-starknet" / "deployments" /
                    "sepolia_e2e.json")
    a = ap.parse_args()
    owner_file = a.owner_file.resolve()
    if ROOT in owner_file.parents:
        sys.exit("the owner file must live outside the repository")
    work = (a.work or owner_file.parent / "engine").resolve()
    work.mkdir(parents=True, exist_ok=True)
    os.environ["ICEBERG_SESSION_ROOT"] = str(work)
    os.environ.pop("ICEBERG_SESSION_HOME", None)
    os.environ.pop("POLICY_WALLET_RPC_URL", None)
    os.environ["ICEBERG_L1_RPC_URL"] = a.l1_rpc
    out: dict = {"steps": []}
    try:
        run(a, json.loads(owner_file.read_text()), work, out)
    except Exception as e:   # noqa: BLE001 - a step that raised is recorded with what ran before it
        out["steps"].append({"step": "stopped", "ok": False, "error": f"{type(e).__name__}: {e}"[:600]})
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=1), encoding="utf-8")
    failed = [s["step"] for s in out["steps"] if not s["ok"]]
    for s in out["steps"]:
        print(f"{'PASS' if s['ok'] else 'FAIL'}  {s['step']}")
    print(f"{len(out['steps']) - len(failed)}/{len(out['steps'])} steps passed; written: {a.out}")
    return 1 if failed else 0


def run(a, owner_info: dict, work: Path, out: dict) -> None:
    from starknet_py.hash.selector import get_selector_from_name
    from starknet_py.net.account.account import Account
    from starknet_py.net.client_errors import ClientError
    from starknet_py.net.client_models import Call
    from starknet_py.net.full_node_client import FullNodeClient
    from starknet_py.net.models import StarknetChainId
    from starknet_py.net.signer.key_pair import KeyPair

    from core import chain
    chain.set_active("starknet-sepolia")
    import iceberg_engine
    from iceberg_engine import admin
    from starknet_wallet import deploy, tokens

    admin.webbrowser.open = lambda *x, **k: True       # this script plays the browser and the wallet extension
    client = FullNodeClient(node_url=a.rpc)
    key = KeyPair.from_private_key(int(owner_info["private_key"], 16))
    owner_address = int(owner_info["address"], 16)
    owner = Account(address=owner_address, client=client, chain=StarknetChainId.SEPOLIA, key_pair=key)
    bob = a.bob or f"0x{secrets.randbits(250):064x}"
    password = secrets.token_urlsafe(18)
    steps: list[dict] = out["steps"]
    out.update({"network": "SN_SEPOLIA", "rpc": urlsplit(a.rpc).hostname, "l1_rpc": urlsplit(a.l1_rpc).hostname,
                "owner": f"0x{owner_address:064x}", "bob": bob, "started": int(time.time())})
    ids = iter(range(1, 10 ** 6))

    def call(op, **params):
        reply = json.loads(iceberg_engine.dispatch(json.dumps({"id": next(ids), "op": op, "params": params}),
                                                   lambda _: None))
        return reply["result"] if reply["kind"] == "result" else {"error": reply["error"]}

    def step(name: str, ok: bool, **detail):
        steps.append({"step": name, "ok": bool(ok), **detail})
        print(("ok   " if ok else "FAIL ") + name, flush=True)
        return ok

    async def strk(who: int) -> int:
        lo, hi = await client.call_contract(Call(tokens.STRK.address, get_selector_from_name("balance_of"), [who]))
        return lo + (hi << 128)

    def play_wallet(url: str) -> str:
        calls = page_data(url)["calls"]

        async def send():
            sent = await owner.execute_v3([Call(int(c["contract_address"], 16), get_selector_from_name(c["entry_point"]),
                                                [int(v, 16) for v in c["calldata"]]) for c in calls], auto_estimate=True)
            await client.wait_for_tx(sent.transaction_hash, check_interval=3, retries=200)
            return hex(sent.transaction_hash)
        tx = asyncio.run(send())
        report(url, {"state": "sent", "hash": tx, "account": hex(owner_address)})
        return tx

    def owner_action(pid: str, action: str, **args) -> tuple[str, dict]:
        begun = call("admin.chain.begin", id=pid, action=action, args=args)
        if "token" not in begun:
            raise RuntimeError(f"{action}: {begun}")
        tx = play_wallet(begun["url"])
        end = time.monotonic() + SETTLE_TIMEOUT
        while time.monotonic() < end:
            done = call("admin.chain.wait", token=begun["token"], seen=-1)
            if done.get("state") not in ("waiting", "opened", "sent"):
                return tx, done
            time.sleep(3)
        raise RuntimeError(f"{action}: not settled in {SETTLE_TIMEOUT}s")

    # 1 the owner account
    async def ensure_owner():
        try:
            await client.get_class_hash_at(owner_address)
            return None
        except ClientError:
            pass
        deployed = await Account.deploy_account_v3(
            address=owner_address, class_hash=int(owner_info["class_hash"], 16), salt=int(owner_info["salt"], 16),
            key_pair=key, client=client, constructor_calldata=[key.public_key], auto_estimate=True)
        await deployed.wait_for_acceptance(check_interval=3, retries=200)
        return hex(deployed.hash)
    owner_tx = asyncio.run(ensure_owner())
    step("1 owner account deployed", True, deploy_tx=owner_tx, strk=asyncio.run(strk(owner_address)) / UNIT)

    def owner_login() -> dict:
        begun = call("auth.admin.begin", rpc=a.rpc)
        data = page_data(begun["url"])
        report(begun["url"], {"state": "signed", "signature": [hex(v) for v in owner.sign_message(data["typedData"])],
                              "account": hex(owner_address)})
        end, logged = time.monotonic() + 120, {}
        while time.monotonic() < end:
            logged = call("auth.admin.wait", token=begun["token"], seen=-1)
            if logged.get("logged_in") or logged.get("error") or logged.get("state") in ("failed", "refused"):
                break
            time.sleep(1)
        return logged

    # 2 the owner logs in with an account signature
    logged = owner_login()
    step("2 owner login checked by the account contract (SNIP-12)", logged.get("logged_in") is True,
         role=(logged.get("auth") or {}).get("role"), error=logged.get("error"))

    # 3 the IcebergAccount class
    async def declare():
        return await deploy.declare_if_needed(owner, (ARTIFACTS / "IcebergAccount.contract_class.json").read_text(),
                                              (ARTIFACTS / "IcebergAccount.compiled_contract_class.json").read_text())
    class_hash, _ = asyncio.run(declare())
    listed = call("admin.list")
    step("3 IcebergAccount class on Sepolia", listed.get("can_deploy") is True, class_hash=f"0x{class_hash:064x}")

    # 4 a wallet, deployed and funded through the owner page
    pid = call("admin.create", label="Sepolia E2E", password=password)["profile"]["id"]
    deploy_tx, done = owner_action(pid, "deploy", per_tx=PER_TX, daily=DAILY, days=7, recipients=[bob],
                                   fund=FUND_STRK, fee_per_tx=FEE_PER_TX, fee_daily=FEE_DAILY)
    wallet = (done.get("recorded") or {}).get("wallet")
    step("4 IcebergAccount deployed and funded through the owner page",
         done.get("state") == "confirmed" and wallet is not None, tx=deploy_tx, account=wallet,
         record_error=done.get("record_error"))
    out["account"] = wallet
    call("admin.session_book.remove", id=pid, name="bob")     # the book starts from the demo contacts
    booked = call("admin.session_book.add", id=pid, name="bob", address=bob)
    if "error" in booked:
        raise RuntimeError(f"address book: {booked}")

    # 5 the user's request, through the whole pipeline, approved and signed
    logged = call("pw.login", name=pid, password=password)
    before = asyncio.run(strk(int(bob, 16)))
    ran = call("run", segments=[{"source": "user", "content": f"please pay bob {PAY} STRK"}])
    flow = ran.get("payment") if isinstance(ran, dict) else None      # the held payment (payments.hold)
    detail = {"login_error": logged.get("error"), "run_error": ran.get("error"),
              "card": (flow or {}).get("preview", {}).get("summary"), "run": ran.get("summary"),
              "why": {k: json.dumps(v, default=str)[:300] for k, v in (ran.get("record") or {}).items()
                      if k in ("pllm", "verify", "exec", "policy", "error", "stopped_at")}}
    result = {}
    if flow:
        approved = call("pw.approve", flow=flow["id"], password=password, digest=flow["preview"]["digest"],
                        acknowledged=flow["preview"]["required_acks"])
        result = (approved.get("flow") or {}).get("result") or approved
    paid = asyncio.run(strk(int(bob, 16))) - before
    step("5 'please pay bob 0.05 STRK' planned locally, approved, signed and mined", paid == int(float(PAY) * UNIT),
         tx=result.get("tx_hash"), status=result.get("status"), bob_received=paid / UNIT, **detail)
    out["payment_tx"] = result.get("tx_hash")
    if result.get("tx_hash"):
        receipt = asyncio.run(client.get_transaction_receipt(int(result["tx_hash"], 16)))
        transfer = get_selector_from_name("Transfer")
        events = [e for e in receipt.events if e.from_address == tokens.STRK.address and e.keys[:1] == [transfer]]
        step("5 STRK Transfer event layout: keys [selector, from, to], data [low, high]",
             len(events) >= 1 and all(len(e.keys) == 3 and len(e.data) == 2 for e in events),
             layouts=[[len(e.keys), len(e.data)] for e in events])
        history = call("pw.payments.chain")
        step("5 the payment is in the history read from the chain",
             any(r.get("tx") == f"0x{int(result['tx_hash'], 16):064x}" and r.get("status") == "confirmed"
                 for r in history.get("rows", [])), error=history.get("error"))

    # 6 the account refuses raw session-key transactions on its own
    from policy_wallet.keystore import Keystore, decrypt_key
    ks = Keystore.load(work / "profiles" / pid / "session_keystore.json")
    session_key = KeyPair.from_private_key(int.from_bytes(decrypt_key(ks, password), "big"))

    class SessionSigner:
        def __init__(self):
            from starknet_py.net.signer.stark_curve_signer import StarkCurveSigner
            self._inner = StarkCurveSigner(int(wallet, 16), session_key, StarknetChainId.SEPOLIA)

        @property
        def public_key(self):
            return session_key.public_key

        def sign_transaction(self, tx):
            return [session_key.public_key, *self._inner.sign_transaction(tx)]

    agent = Account(address=int(wallet, 16), client=client, chain=StarknetChainId.SEPOLIA, signer=SessionSigner())
    eve = f"0x{secrets.randbits(250):064x}"

    async def raw(to: str, amount: int):
        nonce = await agent.get_nonce()
        try:
            sent = await agent.execute_v3(Call(tokens.STRK.address, get_selector_from_name("transfer"),
                                               [int(to, 16), amount, 0]), auto_estimate=True)
            return {"included": hex(sent.transaction_hash)}
        except ClientError as e:
            found = re.findall(r"Iceberg: [a-z0-9 -]+", str(e))
            return {"refused": found[0] if found else str(e)[:400], "nonce_unchanged": await agent.get_nonce() == nonce}
    for name, to, amount, reason in (("6 raw session transfer to an address not on the allowlist", eve, UNIT // 100,
                                      "recipient not allowed"),
                                     ("6 raw session transfer over the per-payment limit", bob, 2 * UNIT, "per-tx limit")):
        got = asyncio.run(raw(to, amount))
        step(name, "refused" in got and reason in got["refused"] and got["nonce_unchanged"], **got)

    # 7 verified reads, linked to Ethereum (owner ops: the session logs out and the owner signs in again)
    call("pw.logout")
    logged = owner_login()
    step("7 owner signed in again after the session logged out", logged.get("logged_in") is True,
         error=logged.get("error"))
    verified = call("admin.chain.verify", id=pid)
    linked = verified.get("linked") or {}
    step("7 storage proof checks out and is linked to the block Ethereum Sepolia accepted",
         verified.get("ok") is True and bool(linked.get("settled_block")) and not verified.get("mismatches"),
         block=verified.get("block"), linked=linked, link_error=verified.get("link_error"),
         proof_error=verified.get("proof_error"), error=verified.get("error"),
         balances=[[t.get("symbol"), t.get("amount")] for t in verified.get("tokens", [])])

    # 8 pause through the owner page; then a session payment is refused by the account
    pause_tx, paused = owner_action(pid, "pause")
    step("8 owner paused the account through the owner page", paused.get("state") == "confirmed", tx=pause_tx)
    got = asyncio.run(raw(bob, UNIT // 100))
    step("8 a raw session transfer to bob is refused while paused",
         "refused" in got and "paused" in got["refused"] and got["nonce_unchanged"], **got)
    out["finished"] = int(time.time())


if __name__ == "__main__":
    sys.exit(main())
