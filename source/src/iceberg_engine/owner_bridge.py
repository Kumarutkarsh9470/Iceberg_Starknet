# TUNABLE PARAMETERS
ACTION_TTL_S = 15 * 60            # an owner action not finished in the owner's wallet within this time expires
MAX_OPEN_ACTIONS = 4              # owner actions waiting at once
MAX_REPORT_BYTES = 2048           # a page report is a few short fields

"""One-page bridge between the native admin panel and the owner's Starknet wallet (Argent X, Braavos), for what the
OWNER account signs.

The native UI cannot talk to a browser extension, and the owner key must not enter Iceberg. So for each owner
action the engine builds the exact calls (admin_starknet.py), registers them here under a random token, and opens
http://127.0.0.1:<port>/a/<token> in the default browser. The page shows what will be signed and asks the owner's
wallet, through the injected wallet API (wallet_requestAccounts, wallet_requestChainId, wallet_switchStarknetChain,
wallet_addInvokeTransaction), to send the listed calls from the owner account. That API has no receipt call, so the
page reports only "sent" with the hash (or "rejected" / "failed" before anything was sent); the engine settles every
action from its own RPC's receipt (settle). A report never carries a contract address: for a deploy the engine
computed the new account's address itself and checks the account there. An admin LOGIN (tx with "message") is signed
with wallet_signTypedData: the page reports "signed" with the wallet's signature (a list of field elements) and the
account; auth_starknet.py checks it with the account contract.

Bound to 127.0.0.1 on a random port; nothing listens on other interfaces. The page loads no external code
(inline script with a nonce, `connect-src 'self'`), and the only data it holds is the public calls.
A report needs the 128-bit token in the path and the page's own Origin.
"""

import html
import http.server
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

FINAL = frozenset({"confirmed", "failed", "rejected", "canceled", "expired", "signed"})
_SN_FELT = re.compile(r"0x[0-9a-fA-F]{1,64}")   # a Starknet hash or account as a wallet writes it (leading zeros optional)
_SN_ADDR = re.compile(r"0x[0-9a-f]{64}")        # ... as the engine writes it (settle)
_SN_BOUND = 2 ** 251 + 17 * 2 ** 192 + 1        # the Stark field prime: hashes and addresses are below it
MAX_SN_SIGNATURE = 32                           # field elements in a Starknet signature (auth_starknet checks it too)
_NEXT_SIGN = {   # a message-signing action (admin login): no transaction, only a signature
    "waiting": {"opened", "signed", "rejected"},
    "opened": {"opened", "signed", "rejected"},
}
_NEXT_STARKNET = {   # a Starknet owner action: once sent, only the engine's own RPC settles it (settle)
    "waiting": {"opened", "sent", "rejected", "failed"},
    "opened": {"opened", "sent", "rejected", "failed"},
}


def _felt(v) -> str | None:
    """A Starknet hash or account in the engine's form (0x + 64 lowercase hex), or None when it is not one."""
    if not (isinstance(v, str) and _SN_FELT.fullmatch(v)) or int(v, 16) >= _SN_BOUND:
        return None
    return f"0x{int(v, 16):064x}"


@dataclass
class Action:
    token: str
    title: str
    lines: list[str]
    tx: dict                      # {"starknet": True, chainId, chain_name, calls, owner, deploy, expected};
                                  # or {"starknet": True, message, typed_data, accounts, ...} (a login)
    meta: dict                    # engine-side context (profile id, action name); never sent to the page
    created: float = field(default_factory=time.monotonic)
    state: str = "waiting"
    hash: str | None = None
    contract: str | None = None
    account: str | None = None
    error: str | None = None
    signature: list | None = None # a login's result: the wallet's signature, a list of field elements
    version: int = 0              # bumped on every change; wait() wakes on it

    def public(self) -> dict:
        # via: where the owner signs it: this bridge's page in this computer's browser
        return {"token": self.token, "title": self.title, "state": self.state, "version": self.version, "hash": self.hash,
                "contract": self.contract, "account": self.account, "error": self.error,
                "via": self.meta.get("via", "browser")}


class Bridge:
    def __init__(self):
        self._actions: dict[str, Action] = {}
        self._cond = threading.Condition()
        self._server: http.server.ThreadingHTTPServer | None = None

    # ---- engine side ----
    @property
    def origin(self) -> str:
        self._start()
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def url(self, token: str) -> str:
        return f"{self.origin}/a/{token}"

    def _start(self) -> None:
        if self._server is not None:
            return
        bridge = self

        class Handler(_Handler):
            owner = bridge

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, name="owner-bridge", daemon=True).start()

    def _expire(self) -> None:
        now = time.monotonic()
        for a in self._actions.values():
            # "sent" is never expired: the transaction may still be mined; admin.py settles it from the receipt
            if a.state not in FINAL and a.state != "sent" and now - a.created > ACTION_TTL_S:
                a.state, a.error = "expired", "Not finished in the owner's wallet in time."
                a.version += 1
        for t in [t for t, a in self._actions.items() if a.state in FINAL and now - a.created > 2 * ACTION_TTL_S]:
            del self._actions[t]

    def register(self, title: str, lines: list[str], tx: dict, meta: dict) -> Action:
        with self._cond:
            self._expire()
            if sum(a.state not in FINAL for a in self._actions.values()) >= MAX_OPEN_ACTIONS:
                raise ValueError("Too many owner actions are waiting for the owner's wallet. Finish or cancel one first.")
            a = Action(secrets.token_hex(16), title, lines, tx, meta)
            self._actions[a.token] = a
        self._start()
        return a

    def get(self, token: str) -> Action | None:
        with self._cond:
            self._expire()
            return self._actions.get(token) if isinstance(token, str) else None

    def open_logins(self) -> list[Action]:
        """Admin login (message-signing) actions still waiting."""
        with self._cond:
            self._expire()
            return [a for a in self._actions.values()
                    if a.state not in FINAL and a.meta.get("action") == "login"]

    def open_actions(self) -> list[Action]:
        """Owner TRANSACTIONS still waiting (message-signing actions, i.e. logins, are not listed)."""
        with self._cond:
            self._expire()
            return [a for a in self._actions.values() if a.state not in FINAL and "message" not in a.tx]

    def cancel(self, token: str) -> None:
        with self._cond:
            a = self._actions.get(token)
            if a and a.state not in FINAL:
                a.state, a.error = "canceled", ("Stopped watching in Iceberg. The transaction may still be mined."
                                                if a.state == "sent" else "Canceled in Iceberg.")
                a.version += 1
                self._cond.notify_all()

    def wait(self, token: str, seen: int, timeout: float) -> Action | None:
        """Block until the action changed since version `seen`, it is final, or `timeout` passes."""
        end = time.monotonic() + timeout
        with self._cond:
            while True:
                self._expire()
                a = self._actions.get(token)
                if a is None or a.version != seen or a.state in FINAL:
                    return a
                left = end - time.monotonic()
                if left <= 0:
                    return a
                self._cond.wait(min(left, 5.0))

    def settle(self, token: str, ok: bool, contract: str | None, error: str | None = None) -> None:
        """Result read by the ENGINE's RPC for a sent transaction (the page may be closed by then)."""
        with self._cond:
            a = self._actions.get(token)
            if a and a.state == "sent":
                a.state = "confirmed" if ok else "failed"
                a.contract = contract if ok and isinstance(contract, str) and _SN_ADDR.fullmatch(contract) else a.contract
                text = "".join(c for c in error if c.isprintable())[:200] if isinstance(error, str) else ""
                a.error = None if ok else (text or "The transaction reverted.")
                a.version += 1
                self._cond.notify_all()

    # ---- page side ----
    def report(self, token: str, body: dict) -> tuple[int, str]:
        with self._cond:
            self._expire()
            a = self._actions.get(token)
            if a is None:
                return 404, "unknown action"
            return self._report_starknet(a, body)

    def _report_starknet(self, a: Action, body: dict) -> tuple[int, str]:
        """A page's report (under self._cond): a hash and the account that sent it, never a result; or, for a login,
        the wallet's signature and the account that made it."""
        sign = "message" in a.tx
        state = body.get("state")
        if state not in (_NEXT_SIGN if sign else _NEXT_STARKNET).get(a.state, ()):
            return 409, f"cannot go from {a.state} to {state}"
        sig = body.get("signature")
        if body.get("contract") is not None or (sig is not None and not (sign and state == "signed")):
            return 400, "a report carries no contract, and a signature only when it signs"
        if sign and (body.get("hash") is not None or (state == "signed" and body.get("account") is None)):
            return 400, "signed needs the account, and no hash"
        if state == "signed" and not (isinstance(sig, list) and 1 <= len(sig) <= MAX_SN_SIGNATURE
                                      and all(_felt(x) is not None for x in sig)):
            return 400, "signed needs the wallet's signature (a list of field elements)"
        h, account, error = body.get("hash"), body.get("account"), body.get("error")
        if h is not None and _felt(h) is None:
            return 400, "bad hash"
        if account is not None and _felt(account) is None:
            return 400, "bad address"
        if state == "sent" and h is None:
            return 400, "sent needs a hash"
        h, account = _felt(h) if h is not None else None, _felt(account) if account is not None else None
        a.state = state
        a.signature = [_felt(x) for x in sig] if state == "signed" else a.signature
        a.hash = h or a.hash
        a.account = account or a.account
        a.error = "".join(c for c in error if c.isprintable())[:200] if isinstance(error, str) else None
        a.version += 1
        self._cond.notify_all()
        return 200, "ok"


class _Handler(http.server.BaseHTTPRequestHandler):
    owner: Bridge
    server_version = "iceberg"
    sys_version = ""

    def log_message(self, *_):   # the engine's stderr is the UI's log; keep it quiet
        pass

    def _send(self, code: int, body: str, ctype: str, extra: dict | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(data)), "Cache-Control": "no-store",
                     "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
                     "X-Frame-Options": "DENY", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self) -> bool:
        """DNS rebinding: a page on another site whose name resolves to 127.0.0.1 sends its own Host header.
        Only requests addressed to this exact origin are served."""
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_address[1]}"

    def _token(self, suffix: str = "") -> str | None:
        m = re.fullmatch(r"/a/([0-9a-f]{32})" + re.escape(suffix), self.path)
        return m[1] if m else None

    def do_GET(self):
        if not self._host_ok():
            return self._send(421, "wrong host", "text/plain")
        token = self._token()
        a = self.owner.get(token) if token else None
        if a is None:
            return self._send(404, "Not found. Start the action again from Iceberg.", "text/plain; charset=utf-8")
        if a.state in FINAL:   # e.g. reloaded after closing: a page here could send a transaction nobody watches
            return self._send(410, f"This action is {a.state}. Start it again from Iceberg.", "text/plain; charset=utf-8")
        if a.state == "waiting":
            self.owner.report(token, {"state": "opened"})
        nonce = secrets.token_urlsafe(16)
        csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self._send(200, _page(a, nonce), "text/html; charset=utf-8", {"Content-Security-Policy": csp})

    def do_POST(self):
        if not self._host_ok():
            return self._send(421, "wrong host", "text/plain")
        token = self._token("/report")
        origin = self.headers.get("Origin")
        if token is None or origin != self.owner.origin:
            return self._send(403, "forbidden", "text/plain")
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            return self._send(415, "json only", "text/plain")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 < n <= MAX_REPORT_BYTES:
            return self._send(413, "too large", "text/plain")
        try:
            body = json.loads(self.rfile.read(n))
        except ValueError:
            return self._send(400, "bad json", "text/plain")
        code, msg = self.owner.report(token, body if isinstance(body, dict) else {})
        self._send(code, msg, "text/plain")


def _page(a: Action, nonce: str) -> str:
    return _starknet_sign_page(a, nonce) if "message" in a.tx else _starknet_page(a, nonce)


def _starknet_page(a: Action, nonce: str) -> str:
    tx = a.tx
    chain_hex = hex(int.from_bytes(tx["chainId"].encode("ascii"), "big"))
    data = json.dumps({"calls": tx["calls"], "owner": tx.get("owner"), "deploy": bool(tx.get("deploy")),
                       "chainHex": chain_hex, "chainName": tx["chain_name"], "title": a.title}).replace("<", "\\u003c")
    lines = "".join(f"<li>{html.escape(l)}</li>" for l in a.lines)
    calls = []
    for c in tx["calls"]:
        raw = ", ".join(c["calldata"])
        raw = raw if len(raw) <= 300 else raw[:300] + f"… ({len(c['calldata'])} values)"
        calls.append(f"<div>call <code>{html.escape(c['entry_point'])}</code> on <code>{html.escape(c['contract_address'])}</code></div>"
                     f"<div>calldata <code>{html.escape(raw) or '(none)'}</code></div>")
    who = (f"Send from {tx['owner']}" + (" (the account logged in to Iceberg: the new account is bound to it)."
                                          if tx.get("deploy") else ", the account's owner.")) if tx.get("owner") else ""
    return _STARKNET_TEMPLATE.format(nonce=nonce, title=html.escape(a.title), lines=lines, calls="".join(calls),
                                     who=html.escape(who), chain=html.escape(tx["chain_name"]), data=data,
                                     style=_STYLE.format(nonce=nonce))


def _starknet_sign_page(a: Action, nonce: str) -> str:
    tx = a.tx
    chain_hex = hex(int.from_bytes(tx["chainId"].encode("ascii"), "big"))
    accounts = tx.get("accounts") or []
    data = json.dumps({"typedData": tx["typed_data"], "accounts": accounts, "chainHex": chain_hex,
                       "chainName": tx["chain_name"]}).replace("<", "\\u003c")
    who = ("Sign with " + " or ".join(accounts) + "." if accounts
           else "The Starknet account you sign with logs in as admin.")
    return _STARKNET_SIGN_TEMPLATE.format(nonce=nonce, title=html.escape(a.title), message=html.escape(tx["message"]),
                                          who=html.escape(who), chain=html.escape(tx["chain_name"]), data=data,
                                          style=_STYLE.format(nonce=nonce))


_STYLE = """<style nonce="{nonce}">
:root {{ color-scheme: light dark; --fg:#1f1d20; --muted:#6d6468; --bg:#f6f3f1; --card:#fff; --line:#ddd5d0; --acc:#2f6ea6; --bad:#b3261e; --ok:#2e7d4f; }}
@media (prefers-color-scheme: dark) {{ :root {{ --fg:#fecdb2; --muted:#ab8a79; --bg:#201e21; --card:#2b292d; --line:#4f474d; --acc:#7aaedc; --bad:#e06b74; --ok:#b1b695; }} }}
body {{ margin:0; padding:32px 16px; font:14px/1.5 ui-monospace, "IBM Plex Mono", monospace; color:var(--fg); background:var(--bg); }}
main {{ max-width:640px; margin:auto; }}
h1 {{ font-size:18px; margin:0 0 4px; }} .muted {{ color:var(--muted); }}
section {{ background:var(--card); border:1px solid var(--line); border-radius:4px; padding:14px 16px; margin:16px 0; }}
ul {{ margin:0; padding-left:18px; }} code {{ overflow-wrap:anywhere; font-size:12px; }} .pre {{ white-space:pre-wrap; }}
button {{ font:inherit; padding:8px 16px; border-radius:4px; border:1px solid var(--line); background:var(--card); color:var(--fg); cursor:pointer; margin-right:8px; }}
button.primary {{ background:var(--acc); border-color:var(--acc); color:var(--bg); }} button:disabled {{ opacity:.45; cursor:default; }}
#msg.bad {{ color:var(--bad); }} #msg.ok {{ color:var(--ok); }}
</style>"""



_STARKNET_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Iceberg · {title}</title>
{style}</head><body><main>
<h1>◆ {title}</h1>
<p class="muted">Signed in your Starknet wallet (Argent X or Braavos) by your owner account, on {chain}. Iceberg never sees that key. Compare what the wallet shows with this page before you confirm.</p>
<section><ul>{lines}</ul></section>
<section class="muted">{calls}</section>
<p><code>{who}</code></p>
<p id="wallets"></p>
<p><button id="no">cancel</button></p>
<p id="msg" role="status"></p>
</main>
<script nonce="{nonce}">
const A = {data};
const $ = (id) => document.getElementById(id);
const say = (t, cls) => {{ $("msg").textContent = t; $("msg").className = cls || ""; }};
const report = (body) => fetch(location.pathname + "/report", {{ method: "POST", headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify(body) }}).catch(() => null);
const same = (a, b) => {{ try {{ return BigInt(a) === BigInt(b); }} catch (_) {{ return false; }} }};
const refused = (e) => e && (e.code === 113 || /refused|reject|cancel/i.test(String(e.message || e)));
let busy = false, sent = false;
// Each wallet extension injects its own object (get-starknet names); the same object can appear under two names.
const found = [window.starknet_argentX, window.starknet_braavos, window.starknet].filter((w, i, all) => w && typeof w.request === "function" && all.indexOf(w) === i);
async function go(w, buttons) {{
  if (busy) return; busy = true; buttons.forEach((b) => b.disabled = true); $("no").disabled = true;
  try {{
    const [account] = await w.request({{ type: "wallet_requestAccounts" }});
    if (!account) throw new Error("The wallet returned no account.");
    let chain = await w.request({{ type: "wallet_requestChainId" }});
    if (!same(chain, A.chainHex)) {{
      say("Switching the wallet to " + A.chainName + "…");
      await w.request({{ type: "wallet_switchStarknetChain", params: {{ chainId: A.chainHex }} }});
      chain = await w.request({{ type: "wallet_requestChainId" }});
      if (!same(chain, A.chainHex)) throw new Error("The wallet is on another network; this wallet is on " + A.chainName + ".");
    }}
    if (A.owner && !same(account, A.owner))
      throw new Error("Connected account " + account + " is not " + A.owner + (A.deploy ? ", the account logged in to Iceberg" : ", the account's owner") + ". Switch accounts in the wallet and try again.");
    say("Confirm in the wallet…");
    const res = await w.request({{ type: "wallet_addInvokeTransaction", params: {{ calls: A.calls }} }});
    const hash = res && res.transaction_hash;
    if (!hash) throw new Error("The wallet returned no transaction hash.");
    sent = true;
    await report({{ state: "sent", hash, account }});
    say("Sent " + hash + ". Iceberg checks the result through its own RPC: you can close this tab and go back to Iceberg.", "ok");
  }} catch (e) {{
    // Before a hash exists nothing was sent: report the problem and let the owner fix it and retry here.
    const text = refused(e) ? "Rejected in the wallet. Nothing was sent." : String(e && e.message || e).slice(0, 200);
    if (!sent) await report({{ state: "opened", error: text }});
    say(text, "bad");
    if (!sent) {{ buttons.forEach((b) => b.disabled = false); $("no").disabled = false; busy = false; }}
  }}
}}
if (!found.length) {{
  say("No Starknet wallet was found in this browser. Open this page in the browser where Argent X or Braavos is installed.", "bad");
}} else {{
  const buttons = found.map((w) => {{
    const b = document.createElement("button");
    b.className = "primary";
    b.textContent = "send with " + String(w.name || w.id || "wallet").slice(0, 40);
    return b;
  }});
  buttons.forEach((b, i) => {{ b.addEventListener("click", () => go(found[i], buttons)); $("wallets").appendChild(b); }});
}}
$("no").addEventListener("click", async () => {{ await report({{ state: "rejected", error: "Canceled on the owner page." }}); say("Canceled. You can close this tab.", "bad"); $("no").disabled = true; document.querySelectorAll("#wallets button").forEach((b) => b.disabled = true); }});
window.addEventListener("pagehide", () => {{
  if (sent) return;
  const error = busy ? "The page was closed while the wallet was open. If you confirmed there anyway, the transaction may still be mined."
                     : "The owner page was closed. Nothing was sent.";
  fetch(location.pathname + "/report", {{ method: "POST", keepalive: true, headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify({{ state: "rejected", error }}) }}).catch(() => null);
}});
</script></body></html>
"""

_STARKNET_SIGN_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Iceberg · {title}</title>
{style}</head><body><main>
<h1>◆ {title}</h1>
<p class="muted">Your Starknet wallet (Argent X or Braavos) asks you to sign the message below. A signature sends no
transaction and costs nothing. Iceberg asks your account on {chain} whether the signature is its own, then logs you in
as admin. It never sees the key.</p>
<p><code>{who}</code></p>
<section><code class="pre">{message}</code></section>
<p id="wallets"></p>
<p><button id="no">cancel</button></p>
<p id="msg" role="status"></p>
</main>
<script nonce="{nonce}">
const A = {data};
const $ = (id) => document.getElementById(id);
const say = (t, cls) => {{ $("msg").textContent = t; $("msg").className = cls || ""; }};
const report = (body) => fetch(location.pathname + "/report", {{ method: "POST", headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify(body) }}).catch(() => null);
const same = (a, b) => {{ try {{ return BigInt(a) === BigInt(b); }} catch (_) {{ return false; }} }};
const refused = (e) => e && (e.code === 113 || /refused|reject|cancel/i.test(String(e.message || e)));
let busy = false, done = false;
const found = [window.starknet_argentX, window.starknet_braavos, window.starknet].filter((w, i, all) => w && typeof w.request === "function" && all.indexOf(w) === i);
async function go(w, buttons) {{
  if (busy) return; busy = true; buttons.forEach((b) => b.disabled = true); $("no").disabled = true;
  try {{
    const [account] = await w.request({{ type: "wallet_requestAccounts" }});
    if (!account) throw new Error("The wallet returned no account.");
    if (A.accounts.length && !A.accounts.some((x) => same(x, account)))
      throw new Error("The wallet is connected with " + account + ", which cannot log in. Switch to " + A.accounts.join(" or ") + " in the wallet, then press the button again.");
    let chain = await w.request({{ type: "wallet_requestChainId" }});
    if (!same(chain, A.chainHex)) {{
      say("Switching the wallet to " + A.chainName + "…");
      await w.request({{ type: "wallet_switchStarknetChain", params: {{ chainId: A.chainHex }} }});
      chain = await w.request({{ type: "wallet_requestChainId" }});
      if (!same(chain, A.chainHex)) throw new Error("The wallet is on another network; sign in on " + A.chainName + ".");
    }}
    say("Sign in the wallet…");
    const raw = await w.request({{ type: "wallet_signTypedData", params: A.typedData }});
    if (!Array.isArray(raw) || !raw.length) throw new Error("The wallet returned no signature.");
    const signature = raw.map((x) => "0x" + BigInt(x).toString(16));
    done = true;
    await report({{ state: "signed", signature, account }});
    say("Signed. You can close this tab and go back to Iceberg.", "ok");
  }} catch (e) {{
    const text = refused(e) ? "Rejected in the wallet. You are not logged in." : String(e && e.message || e).slice(0, 400);
    await report({{ state: "opened", error: text.slice(0, 200) }});
    say(text, "bad");
    buttons.forEach((b) => b.disabled = false); $("no").disabled = false; busy = false;
  }}
}}
if (!found.length) {{
  say("No Starknet wallet was found in this browser. Open this page in the browser where Argent X or Braavos is installed.", "bad");
}} else {{
  const buttons = found.map((w) => {{
    const b = document.createElement("button");
    b.className = "primary";
    b.textContent = "sign with " + String(w.name || w.id || "wallet").slice(0, 40);
    return b;
  }});
  buttons.forEach((b, i) => {{ b.addEventListener("click", () => go(found[i], buttons)); $("wallets").appendChild(b); }});
}}
$("no").addEventListener("click", async () => {{ await report({{ state: "rejected", error: "Canceled on the login page." }}); say("Canceled. You can close this tab.", "bad"); $("no").disabled = true; document.querySelectorAll("#wallets button").forEach((b) => b.disabled = true); }});
window.addEventListener("pagehide", () => {{
  if (done) return;
  fetch(location.pathname + "/report", {{ method: "POST", keepalive: true, headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify({{ state: "rejected", error: "The login page was closed. You are not logged in." }}) }}).catch(() => null);
}});
</script></body></html>
"""


BRIDGE = Bridge()
