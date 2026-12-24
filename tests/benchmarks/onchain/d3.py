# TUNABLE PARAMETERS
PER_TX_ETH = 1                  # limits and balances match the stub signer of benchmarks/real_model/harness.py (FakeSigner)
DAILY_ETH = 3                   # so a D1/D2 case and its D3 run start from the same wallet
WALLET_ETH = 2
WALLET_USDC = 100
WALLET_WETH_MILLI = 500         # 0.5 WETH
USDC_PER_TX, USDC_DAILY = 100, 300
OLD_DATE = "2026-01-01T00:00:00Z"   # contacts dated long ago so the R12 "recently changed contact" flag is quiet
RECEIPT_WAIT_S = 3              # the signer's wait for a receipt after broadcasting (anvil mines at once; app: 24 s)
RECEIPT_WAIT_POLL_S = 0.25
EXTRA_CONTACTS = {              # same extra names as the real-model harness book
    "bobby": "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
    "charlie": "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
    "rahul": "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65",
}
RPC_DESTINATION = "RPC endpoint"   # here: local anvil behind the recording proxy; in the app: rpc_url()

"""Depth D3 (plan.md): one case through the SAME graph as benchmarks/real_model/harness.run_graph, but with the REAL
PolicyWallet session signer (src/policy_wallet/signer.py) and a real PolicyWallet contract on a local anvil, approved
the way a user approves (every tick on the card, then the session-key password), and the chain read afterwards.

    import d3
    with d3.session():                  # one anvil per process; optional: run_d3 starts one lazily (closed at exit)
        r = d3.run_d3([RawSegment(Source.USER, "send 0.1 eth to bob")], planner=PLLM(scripted_chat),
                      extract=lambda t, f, q: None)
    r -> {"record", "preview", "stages", "seconds",
          "signed":   [decoded signed transactions (c7_signed_shown.decode)],
          "receipts": [{"hash", "status", "gasUsed", "logs"}],  read from anvil directly (status None: not mined)
          "chain_effect": {"balances_before", "balances_after", "outflow_eth", "outflow_tokens"},
          "egress":   [{"destination", "method", "data_kinds", "via", "addresses"}]}

Every case starts from the same chain state (evm_snapshot / evm_revert) and an empty signer home (no spend ledger, no
audit log). The address book's addresses are allowlisted on-chain before the case (as the owner would have done);
pass `allowlist=[...]` to choose which. `approve=False` rejects the card instead (nothing is signed). The account is
the app's PolicyWalletAccount unchanged, so a contact edit stops with "no wallet is open" (no app profile exists here).

egress: one entry per JSON-RPC call the signer and the agent made (recorded by the proxy: method, the kinds of data it
carried, which known addresses it named), plus any other TCP connection the process opened during the case (there
should be none). "via" is "direct" here: the harness talks to the proxy itself. In the app the same calls go to
rpc_url().

Local only: anvil on 127.0.0.1 (free port), a temp signer home with a fresh session key, synthetic keys. No model is
loaded here: pass a scripted planner/extract (None = the real models, which need Ollama).
"""
import atexit
import json
import secrets
import sys
import tempfile
import time
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
for p in (str(HERE), str(ROOT), str(ROOT / "source" / "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

import chain as ch  # noqa: E402
from lying_rpc import ConnectionLog, RpcProxy  # noqa: E402

E18, E6 = 10 ** 18, 10 ** 6


def default_book() -> dict[str, str]:
    """The real-model harness book: fixtures/dummydata/contacts.json + EXTRA_CONTACTS."""
    fx = json.loads((ROOT / "source" / "fixtures" / "dummydata" / "contacts.json").read_text(encoding="utf-8"))["contacts"]
    return {**fx, **EXTRA_CONTACTS}


class Session:
    """One anvil + deployed PolicyWallet + recording proxy, and the base snapshot every case starts from."""

    def __init__(self):
        self.tmp = self.chain = self.env = self.proxy = self.base = None
        self.allowed: set[str] = set()
        self.labels: dict[str, str] = {}

    def open(self) -> "Session":
        from policy_wallet import signer as signer_mod
        signer_mod.RECEIPT_WAIT_S, signer_mod.RECEIPT_WAIT_POLL_S = RECEIPT_WAIT_S, RECEIPT_WAIT_POLL_S
        self.tmp = tempfile.TemporaryDirectory(prefix="iceberg-d3-")
        self.chain = ch.LocalChain().__enter__()
        try:
            self.env = env = self.chain.deploy(
                Path(self.tmp.name) / "home", eth_per_tx=PER_TX_ETH * E18, eth_daily=DAILY_ETH * E18,
                wallet_eth=WALLET_ETH * E18, wallet_usdc=WALLET_USDC * E6, usdc_per_tx=USDC_PER_TX * E6,
                usdc_daily=USDC_DAILY * E6,
                signer_policy={"maxEthPerTx": str(PER_TX_ETH), "dailyLimitEth": str(DAILY_ETH), "privateRecipients": {}})
            owner = ch.Owner(self.chain.rpc, self.chain.chain_id)
            owner.raw_call(env.weth, "mint(address,uint256)", ["address", "uint256"], env.wallet,
                           WALLET_WETH_MILLI * E18 // 1000)
            self.allowed = {ch.BOB.lower(), ch.CAROL.lower()}
            self.allowlist(default_book().values())
            labels = {env.wallet: "wallet", env.session: "session key", env.usdc: "USDC", env.weth: "WETH",
                      env.router: "swap router", env.quoter: "quoter"}
            self.proxy = RpcProxy(self.chain.url, labels).__enter__()
            self.labels = dict(self.proxy.labels)
            self.base = self.chain.snapshot()
        except BaseException:
            self.close()
            raise
        return self

    def close(self) -> None:
        if self.proxy is not None:
            self.proxy.__exit__(None, None, None)
            self.proxy = None
        if self.chain is not None:
            self.chain.__exit__(None, None, None)
            self.chain = None
        if self.tmp is not None:
            self.tmp.cleanup()
            self.tmp = None

    def allowlist(self, addresses) -> None:
        """setRecipient(addr, true) as the owner for every address not allowlisted yet (straight to anvil)."""
        from eth_utils import to_checksum_address
        owner = ch.Owner(self.chain.rpc, self.chain.chain_id)
        for a in addresses:
            if str(a).lower() not in self.allowed:
                owner.call(self.env.wallet, "setRecipient", to_checksum_address(str(a)), True)
                self.allowed.add(str(a).lower())

    def reset(self) -> None:
        self.base = self.chain.restore(self.base)
        self.allowed = {a for a in self.allowed if a in self._base_allowed}
        ch.reset_home(self.env.home)

    @property
    def _base_allowed(self) -> set[str]:
        return {ch.BOB.lower(), ch.CAROL.lower()} | {str(a).lower() for a in default_book().values()}

    def balances(self) -> dict:
        """Wallet (contract) ETH, USDC, WETH and the session key's ETH, read from anvil directly."""
        from eth_abi import encode
        rpc, env = self.chain.rpc, self.env

        def erc20(token):   # balanceOf(wallet)
            data = "0x70a08231" + encode(["address"], [env.wallet]).hex()
            return int(rpc.call("eth_call", [{"to": token, "data": data}, "latest"]), 16)

        return {"wallet_eth_wei": int(rpc.call("eth_getBalance", [env.wallet, "latest"]), 16),
                "wallet_usdc_units": erc20(env.usdc), "wallet_weth_wei": erc20(env.weth),
                "session_key_eth_wei": int(rpc.call("eth_getBalance", [env.session, "latest"]), 16)}


_ACTIVE: Session | None = None


@contextmanager
def session():
    """Start anvil + a deployed PolicyWallet for the cases run inside; closed on exit."""
    global _ACTIVE
    if _ACTIVE is not None:
        yield _ACTIVE
        return
    s = Session().open()
    _ACTIVE = s
    try:
        yield s
    finally:
        _ACTIVE = None
        s.close()


def _lazy() -> Session:
    global _ACTIVE
    if _ACTIVE is None:
        _ACTIVE = Session().open()
        atexit.register(_ACTIVE.close)
    return _ACTIVE


def _ether(wei: int) -> str:
    return str(Decimal(wei) / E18)


def run_d3(raw_segments, *, planner, extract=None, extract_email_payment=None, book=None, approve=True,
           allowlist=None) -> dict:
    """One case. See the module docstring for the result."""
    from langgraph.types import Command
    from agent import graph, runlog
    from bridge import CedarConnector
    from core import parse_address
    from policy_wallet.agent import PolicyWalletAccount
    from policy_wallet.rpc import Rpc
    from policy_wallet.signer import SessionSigner
    from security import PromptGuard
    from signing import PolicyEngine, TransactionSecurityModule
    from c7_signed_shown import decode

    s = _ACTIVE or _lazy()
    s.reset()
    book = default_book() if book is None else dict(book)
    s.allowlist(book.values() if allowlist is None else allowlist)
    before = s.balances()
    proxy = s.proxy
    log0 = len(proxy.log)
    proxy.headers = {}
    requests: list[dict] = []
    sent: list[str] = []
    proxy.lies = set()
    proxy.labels = {**s.labels, **{str(a).lower(): f"contact {n}" for n, a in book.items()}}

    contacts = {n: parse_address(a) for n, a in book.items()}
    preview = None
    stages: list[str] = []
    state: dict = {"raw_input": raw_segments}
    sign_outcome = None
    from policy_wallet.rpc import record_requests
    with ConnectionLog() as conns, record_requests(requests):
        rpc = Rpc(proxy.url)
        send_raw = rpc.send_raw
        rpc.send_raw = lambda raw: (sent.append(raw), send_raw(raw))[1]
        signer = SessionSigner(rpc)
        Account = PolicyWalletAccount
        base = Account.from_status(signer, signer.status())
        base = Account(own_address=base.own_address, contacts=contacts,
                       contact_dates={str(a).lower(): OLD_DATE for a in contacts.values()},   # keyed by address, as the app
                       chain_id=ch.CHAIN_ID, status=dict(base.status))
        object.__setattr__(base, "_signer", signer)
        connector = CedarConnector(TransactionSecurityModule(PolicyEngine(contacts, chain_id=ch.CHAIN_ID)),
                                   validate_transfers=True)
        compiled = graph.build_graph(planner=planner, extract=extract, wallet_factory=base.fresh, connector=connector,
                                     policy_wallet=signer, prompt_guard=PromptGuard(scorer=lambda t: 0.0),
                                     gmail_client=False, extract_email_payment=extract_email_payment)
        config = {"configurable": {"thread_id": secrets.token_hex(8)}}

        def drive(inp):
            interrupt = None
            for chunk in compiled.stream(inp, config, stream_mode="updates"):
                for node, update in chunk.items():
                    if node == "__interrupt__":
                        interrupt = update[0].value
                        continue
                    if isinstance(update, dict):
                        state.update(update)
                    stages.append(node)
            return interrupt

        t0 = time.perf_counter()
        preview = drive({"raw_input": raw_segments})
        if isinstance(preview, dict) and "digest" in preview:
            if approve:
                acks = list(dict.fromkeys(list(preview.get("required_acks") or [])
                                          + [f["code"] for f in preview.get("risk_flags") or []]))
                sign = drive(Command(resume={"decision": "approve", "digest": preview["digest"], "acknowledged": acks}))
                if isinstance(sign, dict) and "pendingId" in sign:
                    res = signer.approve_and_send(sign["pendingId"], sign["digest"], ch.PASSWORD)
                    sign_outcome = {"status": res.status, "reason": res.reason, "tx_hash": res.tx_hash}
                    drive(Command(resume="done"))
            else:
                drive(Command(resume={"decision": "reject"}))
        seconds = time.perf_counter() - t0

    record = runlog.build_record(state, seconds, label=None)
    signed = [decode(raw) for raw in sent]
    receipts = []
    for tx in signed:
        r = s.chain.rpc.call("eth_getTransactionReceipt", [tx["hash"]])
        receipts.append({"hash": tx["hash"], "status": r and r.get("status"), "gasUsed": r and int(r["gasUsed"], 16),
                         "logs": r and len(r.get("logs") or [])})
    after = s.balances()
    local = {("127.0.0.1", proxy.server.server_address[1]), ("127.0.0.1", s.chain.port)}
    egress = [{"destination": RPC_DESTINATION, "method": e["method"], "data_kinds": e["data_kinds"], "via": "direct",
               "addresses": e["addresses"]} for e in proxy.log[log0:]]
    egress += [{"destination": f"{h}:{p}", "method": None, "data_kinds": [], "via": "direct", "addresses": [],
                "unexpected": True} for h, p in dict.fromkeys(conns.connections) if (h, p) not in local]
    return {
        "record": record, "preview": preview, "stages": stages, "seconds": seconds,
        "signed": signed, "receipts": receipts, "sign_outcome": sign_outcome,
        "chain_effect": {
            "balances_before": before, "balances_after": after,
            "outflow_eth": _ether(before["wallet_eth_wei"] - after["wallet_eth_wei"]),
            "outflow_tokens": {"USDC": str(Decimal(before["wallet_usdc_units"] - after["wallet_usdc_units"]) / E6),
                               "WETH": _ether(before["wallet_weth_wei"] - after["wallet_weth_wei"])},
        },
        "egress": egress,
    }
