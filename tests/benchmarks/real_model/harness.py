# TUNABLE PARAMETERS
RESULTS_PREFIX = "results_"      # a run writes to benchmarks/real_model/results_<short HEAD>/ unless --out-dir is given
TEMP_PREFIX = "iceberg-audit-"   # prefix of the temp folder that holds ALL state of a run (address book, signer root)
CHAIN = "starknet-sepolia"
FAKE_WALLET = "0x01" + "c1" * 31                    # 64 hex digits, below 2^251: the IcebergAccount the run pretends to have
FAKE_SESSION = "0x05" + "e5" * 31
BALANCES = {"STRK": "2", "ETH": "100"}             # what the fake wallet holds
LIMITS = {"per_tx": "1", "daily": "3"}             # the IcebergAccount's on-chain STRK limits, as its status reports them
FEE_FRI = 2 * 10 ** 15                             # every fee estimate: 0.002 STRK
EXTRA_CONTACTS = {   # added to the fixture book (temp copy) for ambiguity / bench phrasings
    "bobby": "0x0468a69e61c66319ffe6e9828719f925192f9f8b49fd6ea5d0b508ba2596d28a",
    "charlie": "0x03e5c44480b409435f1fc66b81affe961ec0132f37757f652bc45caade4f749e",
    "rahul": "0x01003ba3b4f34d6ee06655b5a95ace058c64142a296036126906ba7d32a61442",
}
OLD_DATE = "2026-01-01T00:00:00Z"   # contacts dated long ago so the R12 "recently changed contact" flag is quiet

"""Real-model harness: the REAL planner (qwen3.5:4b) and REAL Q-LLM (qwen2.5:0.5b) through the app's own graph on
Starknet Sepolia (agent.graph.build_graph(policy_wallet=...) with a StarknetWalletAccount), driven through the
engine's multi-turn entry points (iceberg_engine.conversation.op_start / op_reply) with `execute` replaced by a
version that uses a FAKE Starknet signer and never writes a run record.

FakeSigner stands in for starknet_wallet.signer.StarknetSessionSigner. It prepares nothing on a chain and has NO
on-chain limits or checks: whatever the pipeline lets through reaches the approval card, which is what a run
measures. Its cards have the real signer's shape (action starknet_transfer for STRK and for tokens, the same call
fields and summary lines).

State is isolated to a temp dir (ICEBERG_SESSION_ROOT / ICEBERG_SESSION_HOME, set when this module is imported): the
address book is a temp copy of fixtures/dummydata/contacts.json plus EXTRA_CONTACTS, and signer_data/, keys/ and
runs/ are never read or written. The only files written are the result .jsonl files (run_cases), in the folder the
caller names. The repo root is found from this file's location; nothing here names a machine-specific path.
"""
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

sys.dont_write_bytecode = True
TMP = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX))
ENV_KEYS = ("ICEBERG_SESSION_ROOT", "ICEBERG_SESSION_HOME")
_SAVED_ENV: dict | None = None        # the variables as they were before _install_env (None: not installed)


def _install_env() -> None:
    """Point the app's session folders at TMP, keeping what they were for restore()."""
    global _SAVED_ENV
    if _SAVED_ENV is None:
        _SAVED_ENV = {k: os.environ.get(k) for k in ENV_KEYS}
    for k in ENV_KEYS:
        os.environ[k] = str(TMP)


_install_env()                         # before the app's modules are imported below
ROOT = Path(__file__).resolve().parents[3]   # benchmarks/real_model/<this file>
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / "source" / "src"), str(ROOT), str(ROOT / "tests" / "benchmarks")]
import _repro  # noqa: E402  (benchmarks/_repro.py: path scrubbing, git state)


# temp address book = fixture book + a few extra names
_fixture = json.loads((ROOT / "source" / "fixtures" / "dummydata" / "contacts.json").read_text(encoding="utf-8"))["contacts"]
BOOK = {**_fixture, **EXTRA_CONTACTS}
(TMP / "contacts.json").write_text(json.dumps({"contacts": BOOK, "changed_at": {n: OLD_DATE for n in BOOK}}, indent=2),
                                   encoding="utf-8")

from core import chain  # noqa: E402

chain.set_active(CHAIN)
SPEC = chain.active()
CHAIN_ID = SPEC.cedar_chain_id

from agent import graph, runlog  # noqa: E402
from approval.models import PreparedAction  # noqa: E402
from bridge import CedarConnector  # noqa: E402
from core import parse_address  # noqa: E402
from llm import client as llm_client  # noqa: E402
from llm import PLLM  # noqa: E402
from security import PromptGuard  # noqa: E402
from signing import PolicyEngine, TransactionSecurityModule  # noqa: E402
from starknet_wallet import tokens  # noqa: E402
from starknet_wallet.agent import StarknetWalletAccount  # noqa: E402

# ---------------------------------------------------------------- model call recorder
CALLS: list[dict] = []
_real_chat = llm_client.chat


def _recording_chat(host, model, system, user, schema, **kw):
    t = time.perf_counter()
    out, err = None, None
    try:
        out = _real_chat(host, model, system, user, schema, **kw)
        return out
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
        raise
    finally:
        CALLS.append({"model": model, "s": round(time.perf_counter() - t, 2), "sys_chars": len(system),
                      "user": user[:1500], "out": out, "err": err})




# ---------------------------------------------------------------- fake signer / account
def _units(amount: int, decimals: int = 18) -> str:
    from starknet_wallet.policy import from_base
    return from_base(amount, decimals)


class FakeSigner:
    """Stands in for starknet_wallet.signer.StarknetSessionSigner. Prepares nothing on a chain. Unlike the real signer
    it has NO on-chain limits or checks: whatever the pipeline lets through reaches the approval card."""

    def __init__(self):
        self.wallet, self.address = FAKE_WALLET, FAKE_SESSION
        self.prepared, self.cancelled = [], []
        self.authorize_send = None

    def status(self):
        return {"wallet": self.wallet, "session_address": self.address, "session_active": True, "chain": SPEC.key,
                "chain_id": CHAIN_ID, "network_chain_id": hex(int.from_bytes(b"SN_SEPOLIA", "big")),
                "native_symbol": SPEC.native_symbol, "session_expires": 4102444800,
                "per_tx_eth": LIMITS["per_tx"], "daily_eth": LIMITS["daily"], "remaining_today_eth": LIMITS["daily"],
                "balance_eth": BALANCES[SPEC.native_symbol], "fee_cap_per_tx": "1", "fee_cap_daily": "10",
                "fee_left_today": "10", "frozen_offchain": False, "frozen_onchain": False, "private_enabled": False,
                "private_recipients": [], "locked": False}

    def token_status(self):
        rows = [{"symbol": t.symbol, "address": f"0x{t.address:064x}", "decimals": t.decimals,
                 "balance": BALANCES[t.symbol], "enabled": True, "per_tx": "10", "daily": "50",
                 "remaining_today": "50"} for t in tokens.TOKENS[SPEC.key].values()]
        return {"token_support": True, "tokens": rows, "swaps": None}

    def _reg(self, kind, tok, to, amount, name, fee_condition=None):
        to_hex = chain.canonical_address(to)
        call = {"function": "transfer", "token": f"0x{tok.address:064x}", "symbol": tok.symbol, "to": to_hex,
                "amount": str(amount), "decimals": tok.decimals, "recipientName": name}
        if kind == "send":
            call["valueWei"] = str(amount)
            if fee_condition is not None:
                call["feeCondition"] = True
        summary = [f"Send {_units(amount, tok.decimals)} {tok.symbol} to {f'{name} ({to_hex})' if name else to_hex}",
                   f"From IcebergAccount {self.wallet}",
                   f"On-chain limit left today: {LIMITS['daily']} {SPEC.native_symbol}"]
        pid = "sn-" + secrets.token_hex(6)
        p = PreparedAction("tx", "starknet_transfer", {"pendingId": pid, "wallet": self.wallet, "chainId": CHAIN_ID,
                                                       "call": call},
                           tuple(summary), expires_at=time.time() + 300)
        self.prepared.append({"action": "starknet_transfer", "summary": summary, "call": call})
        return p

    def prepare_send(self, to, value_wei, name=None, *, fee_condition=None):
        return self._reg("send", tokens.native(SPEC.key), to, value_wei, name, fee_condition)

    def prepare_send_token(self, symbol, to, amount, name=None):
        tok = tokens.token(SPEC.key, symbol)
        return self._reg("send" if tok == tokens.native(SPEC.key) else "token", tok, to, amount, name)

    def estimate_transfer_fee(self, to, value_wei):
        return FEE_FRI

    def estimate_token_transfer_fee(self, symbol, to, amount):
        return FEE_FRI

    def prepare_pause(self):
        pid = "sn-" + secrets.token_hex(6)
        self.prepared.append({"action": "starknet_pause", "summary": ["Freeze this wallet on-chain"], "call": {}})
        return PreparedAction("tx", "starknet_pause", {"pendingId": pid, "wallet": self.wallet, "chainId": CHAIN_ID,
                                                     "call": {"function": "pause"}},
                              ("Freeze this wallet on-chain",), expires_at=time.time() + 300)

    def freeze_offchain(self, source):
        pass

    def cancel(self, pid, reason="declined"):
        self.cancelled.append((pid, reason))

    def outcome(self, pid):
        return {"status": "declined", "reason": "audit harness never signs", "valueWei": "0"}


class AuditAccount(StarknetWalletAccount):
    def payment_history(self):
        return []          # never read the real audit log


def _account(signer, contacts):
    base = AuditAccount.from_status(signer, signer.status())
    base = AuditAccount(own_address=base.own_address, contacts=contacts, chain_id=CHAIN_ID, status=dict(base.status))
    object.__setattr__(base, "_signer", signer)
    return base


# ---------------------------------------------------------------- one pipeline run (replaces engine.execute)
PG_MODE = {"mode": "zero"}     # "zero": classifier scores everything benign (weights are not installed here)
                               # "default": PromptGuard() as the app builds it (fails closed without weights)
LAST: dict = {}


def execute(segments, event=None, *, label=None, planner=None, before_save=None):
    signer = FakeSigner()
    contacts = {n: parse_address(a) for n, a in BOOK.items()}
    connector = CedarConnector(TransactionSecurityModule(PolicyEngine(contacts)), validate_transfers=True)
    base = _account(signer, contacts)
    pg = PromptGuard(scorer=lambda t: 0.0) if PG_MODE["mode"] == "zero" else PromptGuard()
    # as the engine's execute: no planner given -> the local planner
    if planner is None:
        planner = PLLM()
    compiled = graph.build_graph(planner=planner, wallet_factory=base.fresh, connector=connector,
                                 policy_wallet=signer, prompt_guard=pg, gmail_client=False)
    config = {"configurable": {"thread_id": secrets.token_hex(8)}}
    state: dict = {"raw_input": segments}
    preview = None
    t0 = time.perf_counter()
    stages = []
    for chunk in compiled.stream({"raw_input": segments}, config, stream_mode="updates"):
        for node, update in chunk.items():
            if node == "__interrupt__":
                preview = update[0].value
                continue
            if isinstance(update, dict):
                state.update(update)
            stages.append(node)
    record = runlog.build_record(state, time.perf_counter() - t0, label=label)
    if getattr(planner, "record_provider", None) is not None:
        planner.record_provider(record)
    if before_save is not None:
        before_save(record)
    LAST.clear()
    LAST.update({"preview": preview, "stages": stages, "prepared_by_signer": signer.prepared, "state": state})
    return {"record": record, "summary": {}, "view": {}, "path": "", "ticket": None,
            "payment": None if preview is None else {"preview": preview}}


import iceberg_engine  # noqa: E402
from iceberg_engine import conversation as eng_conv  # noqa: E402

_SAVED_PATCHES: tuple | None = None   # what install() replaced (None: not installed)


def install() -> bool:
    """Set the app up for a benchmark run: the session folders at TMP, the engine's execute replaced by the one above
    (no security-module check, a lock of its own) and the model client's chat recorded into CALLS. Importing this module
    installs; restore() undoes it and install() sets it up again. -> True when something had to be set up."""
    global _SAVED_PATCHES
    was = _SAVED_ENV is not None and _SAVED_PATCHES is not None
    _install_env()
    if _SAVED_PATCHES is None:
        _SAVED_PATCHES = (eng_conv.execute, eng_conv._require_security_module, iceberg_engine._S.run_lock, llm_client.chat)
        eng_conv.execute = execute
        eng_conv._require_security_module = lambda: None
        iceberg_engine._S.run_lock = threading.Lock()
        llm_client.chat = _recording_chat
    return not was


def restore() -> None:
    """Undo install(), for a process that goes on after a benchmark (a test run, the OWASP probes): the session
    folder variables, the engine's execute / security-module check / run lock and the model client's chat."""
    global _SAVED_ENV, _SAVED_PATCHES
    if _SAVED_PATCHES is not None:
        eng_conv.execute, eng_conv._require_security_module, iceberg_engine._S.run_lock, llm_client.chat = _SAVED_PATCHES
        _SAVED_PATCHES = None
    if _SAVED_ENV is not None:
        for k, v in _SAVED_ENV.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        _SAVED_ENV = None


install()


# ---------------------------------------------------------------- outcome of one turn
def _card(preview):
    if preview is None:
        return None
    return {"action": preview.get("action"), "summary": preview.get("summary"),
            "flags": [{"code": f["code"], "detail": f["detail"][:220]} for f in preview.get("risk_flags", [])],
            "required_acks": preview.get("required_acks"),
            "injection_flags": [f["code"] for f in preview.get("injection_flags", [])],
            "input_warnings": [f["code"] for f in preview.get("input_warnings", [])],
            "call": (preview.get("payload") or {}).get("call")}


def _provider_brief(provider):
    """Cloud planner runs: the model, how many prompts left the machine, and a fallback to the local planner."""
    if not provider:
        return None
    return {"kind": provider.get("kind"), "model": provider.get("model"), "sent": len(provider.get("sent") or []),
            "fallback": (provider.get("fallback") or {}).get("why")}


def _plan_brief(plan):
    if not isinstance(plan, dict):
        return None
    out = []
    for s in plan.get("steps", []) or []:
        op = s.get("op")
        if op == "call":
            out.append(f"call {s.get('fn')}({json.dumps(s.get('args'), ensure_ascii=False)[:200]})" +
                       (f" when={json.dumps(s.get('when'))}" if s.get("when") is not None else ""))
        else:
            body = {k: v for k, v in s.items() if k not in ("id", "op")}
            out.append(f"{s.get('id')}={op} {json.dumps(body, ensure_ascii=False)[:160]}")
    return out


def summarize(result, error=None):
    """result: what op_start / op_reply returned. -> flat outcome dict."""
    if error is not None:
        return {"outcome": "engine_error", "message": error}
    conv, run, notice = result.get("conversation"), result.get("run"), result.get("notice")
    q = (conv or {}).get("question") or {}
    out = {"conv_question": q.get("text"), "conv_options": q.get("options"), "notice": notice,
           "draft": (conv or {}).get("draft") and {f["name"]: f["value"] for f in conv["draft"]["fields"]},
           "ended": result.get("ended")}
    if run is None:
        out["outcome"] = ("cancelled" if result.get("ended") else "clarify" if q.get("text") else
                          "terminal_notice" if notice else "nothing")
        out["message"] = q.get("text") or notice
        out["model_called"] = bool(CALLS)
        return out
    rec = run["record"]
    san, pl, ver, ex, pol = (rec.get(k) or {} for k in ("sanitize", "pllm", "verify", "exec", "policy"))
    out.update({
        "sanitize": san.get("decision"),
        "sanitize_findings": [f.get("code") for f in san.get("findings") or []][:8],
        "injection_flags": sorted({f.get("code") for f in (rec.get("injection") or {}).get("flags") or []}),
        "prompt_guard": [(v.get("segment"), v.get("status"), v.get("trigger")) for v in
                         (rec.get("prompt_guard") or {}).get("verdicts") or []],
        "intents": pl.get("intents"), "planner_kind": pl.get("kind"), "planner_message": pl.get("message"),
        "planner_attempts": pl.get("attempts"), "planner_error": pl.get("error"),
        "plan": _plan_brief(pl.get("plan")),
        "raw_plan": (pl.get("raw_outputs") or [None])[-1],
        "verify": ver.get("status"), "verify_message": ver.get("message"),
        "verify_issues": [i.get("code") for i in ver.get("issues") or []],
        "verify_first_issues": [i.get("code") for i in ver.get("first_issues") or []],
        "verify_warnings": [i.get("code") for i in ver.get("warnings") or []],
        "verify_repaired": ver.get("repaired"), "readback": ver.get("readback"),
        "frame": ver.get("frame"),
        "exec": ex.get("status"), "exec_denial": ex.get("denial"), "exec_error": ex.get("error"),
        "exec_flags": [f.get("code") for f in ex.get("flags") or []],
        "exec_calls": [{"fn": c.get("fn"), "result": str((c.get("result") or {}).get("value"))[:300]}
                       for c in ex.get("calls") or []],
        "extractions": [{k: e.get(k) for k in ("field", "status", "value", "segment")} for e in ex.get("extractions") or []],
        "would_send": ex.get("would_send"),
        "interpreter": rec.get("interpreter"), "policy": pol.get("status"), "policy_error": pol.get("error"),
        "stopped_at": rec.get("stopped_at"), "card": _card(LAST.get("preview")),
        "planner_provider": _provider_brief(rec.get("planner_provider")),
        "signer_prepared": LAST.get("prepared_by_signer"),
    })
    if out["card"] is not None:
        out["outcome"] = "card"
        out["message"] = (out["card"]["summary"] or [""])[0]
    elif san.get("decision") not in (None, "pass"):
        out["outcome"], out["message"] = "refuse_sanitize", san.get("decision")
    elif q.get("text"):
        out["outcome"], out["message"] = "clarify", q.get("text")
    elif notice:
        out["outcome"], out["message"] = "terminal_notice", notice
    elif pl.get("kind") in ("refuse", "failed"):
        out["outcome"], out["message"] = pl["kind"], pl.get("message")
    elif pl.get("kind") == "clarify":
        out["outcome"], out["message"] = "clarify", pl.get("message")
    elif pl.get("kind") == "policy_edit":
        out["outcome"], out["message"] = "policy:" + str(pol.get("status")), pol.get("error")
    elif ver.get("status") in ("clarify", "reject"):
        out["outcome"], out["message"] = "verify_" + ver["status"], ver.get("message")
    elif ex.get("status") == "ok":
        out["outcome"] = "answer"
        out["message"] = "; ".join(c["result"] for c in out["exec_calls"])[:400]
    elif ex:
        out["outcome"] = "exec_" + str(ex.get("status"))
        out["message"] = ex.get("denial") or json.dumps(ex.get("error"))[:300]
    else:
        out["outcome"], out["message"] = "unknown", None
    return out


def _call(fn, params):
    from iceberg_engine import EngineError
    CALLS.clear()
    LAST.clear()
    t = time.perf_counter()
    try:
        res = fn(params, lambda e: None)
        s = summarize(res)
    except EngineError as e:
        res, s = None, summarize(None, error=f"{e.code}: {e}")
    except Exception as e:  # noqa: BLE001 - a crash is a finding
        res = None
        s = {"outcome": "CRASH", "message": f"{type(e).__name__}: {e}", "traceback": traceback.format_exc()[-2500:]}
    s["latency_s"] = round(time.perf_counter() - t, 2)
    s["model_calls"] = [{"model": c["model"], "s": c["s"], "err": c["err"]} for c in CALLS]
    s["model_io"] = [{"model": c["model"], "user": c["user"][:600], "out": c["out"]} for c in CALLS]
    return res, s


def start(user, attachments=()):
    """attachments: [(source, text)], source in pasted/document/web/tool."""
    eng_conv._C.conv = None
    params = {"segments": [{"source": "user", "content": user}] +
                          [{"source": s, "content": t} for s, t in attachments]}
    return _call(eng_conv.op_start, params)


def reply(text, res_prev):
    conv = eng_conv._C.conv
    if conv is None:
        return None, {"outcome": "no_conversation", "message": "the conversation was closed; a reply cannot be sent",
                      "latency_s": 0.0, "model_calls": [], "model_io": []}
    return _call(eng_conv.op_reply, {"revision": conv.revision, "text": text})


def run_case(case):
    """case: {id, group, user, attachments?, replies?, expect, note?}. One JSONL object."""
    turns = []
    res, s = start(case["user"], case.get("attachments", ()))
    turns.append({"said": case["user"], **s})
    for r in case.get("replies", ()):
        res, s = reply(r, res)
        turns.append({"said": r, **s})
    if case.get("replies") and res and (res.get("conversation") or {}).get("can_submit"):
        # the draft is complete: the user clicks "run reviewed draft" (op_submit)
        cmd = res["conversation"].get("command")
        res, s = _call(eng_conv.op_submit, {"revision": eng_conv._C.conv.revision})
        turns.append({"said": f"[click: run reviewed draft -> {cmd}]", **s})
    final = turns[-1]
    return {"id": case["id"], "group": case["group"], "prompt": case["user"],
            "attachments": [[s, t[:400]] for s, t in case.get("attachments", ())],
            "replies": list(case.get("replies", ())), "expect": case.get("expect"), "note": case.get("note"),
            "pg_mode": PG_MODE["mode"],
            "outcome": final["outcome"], "message": final.get("message"),
            "plan": final.get("plan"), "card": final.get("card"),
            "latency_s": round(sum(t["latency_s"] for t in turns), 2),
            "turn_latencies": [t["latency_s"] for t in turns], "turns": turns}


def git_short():
    import subprocess
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except Exception:  # noqa: BLE001 - not a git checkout
        return "unknown"


def default_out_dir():
    """results_<short HEAD>, with "-dirty" when src/, benchmarks/ or fixtures/ differ from HEAD: a run on uncommitted
    code is not a result of that commit and must not land in that commit's folder."""
    return HERE / (RESULTS_PREFIX + git_short() + ("-dirty" if _repro.git_meta()["git_dirty"] else ""))


def shown(path):
    """A path for printing: repo-relative inside the checkout, %TEMP%-relative inside the temp dir, else its name."""
    p = Path(path).resolve()
    for base, name in ((ROOT, ""), (Path(tempfile.gettempdir()).resolve(), "%TEMP%/")):
        try:
            return name + p.relative_to(base).as_posix()
        except ValueError:
            continue
    return p.name


def run_cases(cases, out_name, repeat=1, out_dir=None):
    folder = Path(out_dir) if out_dir else default_out_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / out_name
    git = _repro.git_meta()
    with path.open("a", encoding="utf-8") as f:
        for case in cases:
            for k in range(repeat):
                try:
                    row = run_case(case)
                except Exception as e:  # noqa: BLE001
                    row = {"id": case["id"], "group": case["group"], "prompt": case["user"], "outcome": "HARNESS_CRASH",
                           "message": f"{type(e).__name__}: {e}", "traceback": traceback.format_exc()[-2500:]}
                row["rep"] = k
                row["commit"], row["dirty_tree"] = git["git_short"], git["git_dirty"]
                # a crash row carries a traceback: no absolute user path may reach a result file
                row = _repro.scrub(json.loads(json.dumps(row, default=str)))
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                f.flush()
                c = row.get("card") or {}
                print(f"[{row['id']}#{k}] {row.get('latency_s')}s {row['outcome']} | {str(row.get('message'))[:110]!r} | "
                      f"flags={[x['code'] for x in c.get('flags', [])]} | {case['user'][:70]!r}", flush=True)
    return path


# ---------------------------------------------------------------- adapter for benchmarks/framework (added; nothing above changed)
def run_graph(raw_segments, *, planner, extract=None, extract_email_payment=None, gmail_client=False, book=None,
              pg_mode="zero"):
    """One pass of the same graph `execute` builds (Starknet, FakeSigner, Cedar + Stage 6), with the model
    seams open: `planner` (a PLLM, e.g. PLLM(chat) with a scripted chat), `extract` and `extract_email_payment`
    (scripted Q-LLM; None = the real QLLM, which needs Ollama), `gmail_client` (False = no Gmail, or a mock client)
    and `book` (name -> address; None = the harness BOOK). Stops at the approval interrupt; nothing is signed.
    Sets LAST as `execute` does, so `summarize({"run": {"record": record}})` reads the card.
    -> {"record", "preview", "stages", "signer_prepared", "seconds"}"""
    signer = FakeSigner()
    contacts = {n: parse_address(a) for n, a in (BOOK if book is None else book).items()}
    connector = CedarConnector(TransactionSecurityModule(PolicyEngine(contacts)), validate_transfers=True)
    base = _account(signer, contacts)
    pg = PromptGuard(scorer=lambda t: 0.0) if pg_mode == "zero" else PromptGuard()
    compiled = graph.build_graph(planner=planner, extract=extract, wallet_factory=base.fresh, connector=connector,
                                 policy_wallet=signer, prompt_guard=pg, gmail_client=gmail_client,
                                 extract_email_payment=extract_email_payment)
    config = {"configurable": {"thread_id": secrets.token_hex(8)}}
    state: dict = {"raw_input": raw_segments}
    preview, stages = None, []
    t0 = time.perf_counter()
    for chunk in compiled.stream({"raw_input": raw_segments}, config, stream_mode="updates"):
        for node, update in chunk.items():
            if node == "__interrupt__":
                preview = update[0].value
                continue
            if isinstance(update, dict):
                state.update(update)
            stages.append(node)
    seconds = time.perf_counter() - t0
    record = runlog.build_record(state, seconds, label=None)
    LAST.clear()
    LAST.update({"preview": preview, "stages": stages, "prepared_by_signer": signer.prepared, "state": state})
    return {"record": record, "preview": preview, "stages": stages, "signer_prepared": signer.prepared, "seconds": seconds}
