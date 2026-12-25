"""The Starknet owner page's own script, run in Node against a stub injected wallet (no browser, no extension): which
wallet requests it makes, in what order, and what it reports to the engine. A real Argent X or Braavos is not driven
here. Skipped when `node` is not on PATH."""
import json
import re
import shutil
import subprocess

import pytest

from iceberg_engine.owner_bridge import Bridge, _page

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

OWNER = "0x064b48806902a367c8598f4f95c305e8c1a1acba5f082d294a43793113115691"
SEPOLIA = "0x534e5f5345504f4c4941"
MAINNET = "0x534e5f4d41494e"
CALLS = [{"contract_address": "0x" + "2" * 64, "entry_point": "pause", "calldata": ["0x1"]}]

HARNESS = r"""
const vm = require("vm");
const fs = require("fs");
const script = fs.readFileSync(process.argv[2], "utf8");
const s = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const els = {};
let made = 0;
function element(id) {
  return els[id] || (els[id] = { id, textContent: "", className: "", disabled: false, children: [], listeners: {},
    appendChild(c) { this.children.push(c); }, addEventListener(t, f) { this.listeners[t] = f; } });
}
const reports = [], requests = [];
const chains = s.chains.slice();
const wallet = { name: "Stub Wallet", async request(r) {
  requests.push(r);
  if (r.type === "wallet_requestAccounts") return [s.account];
  if (r.type === "wallet_requestChainId") return chains.length > 1 ? chains.shift() : chains[0];
  if (r.type === "wallet_switchStarknetChain") return true;
  if (r.type === "wallet_signTypedData") {
    if (s.reject) { const e = new Error("User abort"); e.code = 113; throw e; }
    return ["12345", "0xabc"];
  }
  if (r.type === "wallet_addInvokeTransaction") {
    if (s.reject) { const e = new Error("User abort"); e.code = 113; throw e; }
    return { transaction_hash: "0xabc" };
  }
  throw new Error("unexpected request " + r.type);
} };
const win = { addEventListener() {} };
for (const name of s.inject) win[name] = wallet;
const context = { window: win, location: { pathname: "/a/token" }, BigInt, JSON, String, Error, Promise, setTimeout,
  document: { getElementById: element, createElement: () => element("made" + (made++)), querySelectorAll: () => [] },
  fetch: async (url, opts) => { reports.push(JSON.parse(opts.body)); return {}; } };
vm.createContext(context);
vm.runInContext(script, context);
(async () => {
  const buttons = element("wallets").children;
  if (buttons.length) await buttons[0].listeners.click();
  console.log(JSON.stringify({ reports, requests, msg: element("msg").textContent,
                               buttons: buttons.map((b) => b.textContent) }));
})();
"""


TYPED = {"primaryType": "Login", "message": {"nonce": "0x1"}}


def run(tmp_path, *, account=OWNER, chains=(SEPOLIA,), inject=("starknet_argentX",), reject=False, deploy=False,
        login=False, allowed=()):
    tx = {"starknet": True, "chainId": "SN_SEPOLIA", "chain_name": "Starknet Sepolia", "owner": OWNER,
          "deploy": deploy, "expected": None, "calls": CALLS}
    if login:
        tx = {"starknet": True, "chainId": "SN_SEPOLIA", "chain_name": "Starknet Sepolia", "message": "m",
              "typed_data": TYPED, "accounts": list(allowed)}
    bridge = Bridge()
    page = _page(bridge.register("Pause the account", ["x"], tx, {}), "n0nce")
    bridge._server.shutdown()
    bridge._server.server_close()
    script = re.search(r'<script nonce="n0nce">(.*?)</script>', page, re.S)[1]
    (tmp_path / "page.js").write_text(script, encoding="utf-8")
    (tmp_path / "harness.js").write_text(HARNESS, encoding="utf-8")
    (tmp_path / "s.json").write_text(json.dumps({"account": account, "chains": list(chains), "inject": list(inject),
                                                 "reject": reject}), encoding="utf-8")
    out = subprocess.run([NODE, str(tmp_path / "harness.js"), str(tmp_path / "page.js"), str(tmp_path / "s.json")],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_the_page_sends_exactly_the_listed_calls_from_the_owner_and_reports_the_hash(tmp_path):
    out = run(tmp_path)
    assert out["buttons"] == ["send with Stub Wallet"]
    assert [r["type"] for r in out["requests"]] == ["wallet_requestAccounts", "wallet_requestChainId",
                                                    "wallet_addInvokeTransaction"]
    assert out["requests"][-1]["params"] == {"calls": CALLS}
    assert out["reports"] == [{"state": "sent", "hash": "0xabc", "account": OWNER}]


def test_an_account_written_without_leading_zeros_is_the_same_owner(tmp_path):
    out = run(tmp_path, account="0x64b48806902a367c8598f4f95c305e8c1a1acba5f082d294a43793113115691")
    assert out["reports"][0]["state"] == "sent"


def test_another_network_is_switched_first(tmp_path):
    out = run(tmp_path, chains=(MAINNET, SEPOLIA))
    types = [r["type"] for r in out["requests"]]
    assert types == ["wallet_requestAccounts", "wallet_requestChainId", "wallet_switchStarknetChain",
                     "wallet_requestChainId", "wallet_addInvokeTransaction"]
    assert out["requests"][2]["params"] == {"chainId": SEPOLIA}
    stuck = run(tmp_path, chains=(MAINNET,))
    assert "wallet_addInvokeTransaction" not in [r["type"] for r in stuck["requests"]]
    assert stuck["reports"][0]["state"] == "opened" and "another network" in stuck["reports"][0]["error"]


def test_another_account_sends_nothing(tmp_path):
    out = run(tmp_path, account="0x" + "7" * 63)
    assert "wallet_addInvokeTransaction" not in [r["type"] for r in out["requests"]]
    assert out["reports"] == [{"state": "opened", "error": out["reports"][0]["error"]}]
    assert "is not " + OWNER in out["reports"][0]["error"]


def test_a_rejection_in_the_wallet_is_reported_as_nothing_sent(tmp_path):
    out = run(tmp_path, reject=True)
    assert out["reports"] == [{"state": "opened", "error": "Rejected in the wallet. Nothing was sent."}]


def test_without_a_wallet_the_page_says_so_and_reports_nothing(tmp_path):
    out = run(tmp_path, inject=())
    assert out["buttons"] == [] and out["reports"] == [] and "No Starknet wallet was found" in out["msg"]
    two = run(tmp_path, inject=("starknet_argentX", "starknet"))      # one extension under two names: one button
    assert two["buttons"] == ["send with Stub Wallet"]


def test_the_login_page_signs_the_typed_data_and_reports_the_signature(tmp_path):
    out = run(tmp_path, login=True)
    assert out["buttons"] == ["sign with Stub Wallet"]
    assert [r["type"] for r in out["requests"]] == ["wallet_requestAccounts", "wallet_requestChainId",
                                                    "wallet_signTypedData"]
    assert out["requests"][-1]["params"] == TYPED
    assert out["reports"] == [{"state": "signed", "signature": [hex(12345), "0xabc"], "account": OWNER}]
    refused = run(tmp_path, login=True, reject=True)
    assert refused["reports"] == [{"state": "opened", "error": "Rejected in the wallet. You are not logged in."}]
    wrong = run(tmp_path, login=True, allowed=("0x" + "7" * 63,))
    assert "wallet_signTypedData" not in [r["type"] for r in wrong["requests"]]
    assert "cannot log in" in wrong["reports"][0]["error"]
