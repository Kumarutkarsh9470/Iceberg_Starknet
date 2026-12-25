"""PolicyWallet wiring for the LangGraph pipeline (single process).

    interpret -> request_approval -> approve -> pw_sign -> END
                                         |-> pw_contact -> END (an address-book edit: nothing to sign)
                                         \\-> pw_cancel -> sanitize (edit) | respond (reject / expired / invalid)

approve    interrupt #1: the human sees the preview (summary, risk flags, digest) and approves or rejects. The
           graph checks digest, expiry and acknowledgements (approval.node) before anything else happens.
pw_sign    interrupt #2: {"pendingId", "digest"}. The UI asks the human for the session-key password and calls
           SessionSigner.approve_and_send() DIRECTLY, then resumes with the constant "done". This node reads the
           outcome back from the signer. The password never enters graph state, the checkpointer or the
           resume value; only the public outcome (sent / declined / rejected + tx hash) does.
pw_contact writes an approved address-book edit (policy_wallet.contact_edit.apply). The engine checks the
           session-key password before it resumes the graph (iceberg_engine.payments.op_approve); no interrupt.
pw_cancel  the pending payment is cancelled in the signer, so it can never be signed later.

The Cedar 24h ledgers (ETH, USDC, NFT mints) count a payment while it is or may be on-chain (signer.COUNTED:
sent, pending, unknown, partial). When the chain later shows it failed or never arrived, the signer calls back
(SessionSigner.on_settle) and the amount recorded for it is set to what really went out.
"""

# TUNABLE PARAMETERS
# (none: the approval window is approval.request.APPROVAL_TTL_SECONDS, the signer's limits live in signer.py)

import at_rest
import dataclasses
import enum
import importlib
import inspect
import time
from collections.abc import Iterable

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END
from langgraph.types import interrupt

from core import chain
from core.stage_timing import timed
from approval import approve_node, digest, request_approval_node

from .specs import CONTACT_ACTIONS


def _allowed_types(modules: Iterable[str]) -> list[tuple[str, str]]:
    out = []
    for name in modules:
        mod = importlib.import_module(name)
        for attr, obj in vars(mod).items():
            if (inspect.isclass(obj) and obj.__module__ == name
                    and (dataclasses.is_dataclass(obj) or issubclass(obj, enum.Enum))):
                out.append((name, attr))
    return out


def _wallet_types() -> list[tuple[str, str]]:
    """PolicyWalletAccount and every subclass loaded so far (a chain's own wallet class, such as
    starknet_wallet.agent.StarknetWalletAccount). The run's wallet is in the checkpointed state (state["wallet"]) and
    must come back as its own class after the approval pause; a class missing here comes back as a plain dict.
    Listed by class, not by module, so a subclass defined anywhere does not make its whole module allowed."""
    from .agent import PolicyWalletAccount
    found, todo = [], [PolicyWalletAccount]
    while todo:
        cls = todo.pop()
        if (cls.__module__, cls.__qualname__) not in found:
            found.append((cls.__module__, cls.__qualname__))
            todo.extend(cls.__subclasses__())
    return found


def make_checkpointer(state_modules: Iterable[str], extra_types: Iterable[tuple[str, str]] = ()) -> InMemorySaver:
    """state_modules: modules whose dataclasses/enums may appear in checkpointed state (LangGraph's msgpack
    serializer only restores allow-listed classes). extra_types: single (module, class name) pairs to allow too.

    pickle_fallback: msgpack cannot encode ints >= 2**64, so state holding more than ~18.4 ETH in wei failed
    to checkpoint. Pickle is used only for such values and only loads bytes this process wrote into its own
    memory. Do NOT keep it if the saver is changed to one on disk."""
    return InMemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=[*_allowed_types(state_modules), *extra_types],
                                                  pickle_fallback=True))


def _pending_id(state: dict) -> str | None:
    prepared = state.get("prepared")
    return prepared.payload.get("pendingId") if prepared is not None else None


def _set_recorded(ledger, t: float, old: int, new: int) -> None:
    """Change the amount of one recorded send in place (same time, same sequence number, so the file's sequence
    check still holds); 0 for a payment that moved nothing. signing.ledger.Ledger only appends, so this edits its
    list directly. The file is read again first: another Ledger object may have written it since. An entry
    already pruned (older than 24 h) needs no correction."""
    from signing import ledger as ledger_module
    from signing.store import write_json

    def edited(entries):
        out, hit = list(entries), False
        for i, (ts, v, seq) in enumerate(out):
            if ts == t and v == old:
                out[i], hit = (ts, new, seq), True
                break
        return out, hit
    if ledger.path is not None:
        at_rest.expect_present(ledger.path)
    if ledger.path is not None and ledger.path.exists():
        on_disk, last_seq = ledger_module._parse(ledger_module.read_json(ledger.path), ledger.path)
        on_disk, hit = edited(on_disk)
        if hit:
            write_json(ledger.path, ledger_module._document(on_disk, last_seq))
    ledger._entries, _ = edited(ledger._entries)


def make_sign_node(signer, connector):
    # (pendingId, ledger name) -> [ledger, time recorded, amount]: what the Cedar 24h ledgers hold for a payment
    # (a replayed node must not add twice; a later settlement changes the amount in place)
    recorded: dict[tuple, list] = {}

    def sync(pid, outcome: dict) -> None:
        """Make the ledgers match the payment's outcome. "unknown" = signed and maybe broadcast and "pending" =
        broadcast, not mined yet: counted too, so the 24h totals err on the safe side. "partial": a private batch
        that stopped part way; valueWei is then only the notes sent. "failed" / "dropped": nothing is counted."""
        from core import Wei
        from .signer import COUNTED
        counted = outcome["status"] in COUNTED
        rules = getattr(connector, "security_module", None)
        wants = (("eth", getattr(rules, "ledger", None), int(outcome["valueWei"]) if counted else 0),
                 ("nft", getattr(rules, "nft_ledger", None), 1 if counted and outcome.get("kind") == "nft" else 0),
                 ("usdc", getattr(rules, "usdc_ledger", None), int(outcome.get("usdcUnits") or 0) if counted else 0))
        for name, ledger, want in wants:        # Ledger stores plain integers: wei, one mint, USDC base units
            row = recorded.get((pid, name))
            if ledger is None or want == (row[2] if row else 0):
                continue
            if row is None:
                now = time.time()
                ledger.record(now, Wei(want))
                recorded[(pid, name)] = [ledger, now, want]
            else:
                _set_recorded(row[0], row[1], row[2], want)
                row[2] = want

    def pw_sign(state: dict) -> dict:
        prepared = state["prepared"]
        approval = state["approval"]
        pid = _pending_id(state)
        if not approval.approved or approval.digest != digest(prepared):
            signer.cancel(pid, "the approved payment changed")
            return {"pw_result": {"status": "rejected", "reason": "Nothing was sent: the payment changed after you approved it. Send the request again."},
                    "stopped_at": "pw_sign"}
        interrupt({"pendingId": pid, "digest": approval.digest})   # the UI signs here, then resumes with "done"
        outcome = signer.outcome(pid)
        if outcome is None:                                         # resumed without a final answer: never sign
            signer.cancel(pid, "approval ended without a password")
            outcome = signer.outcome(pid)
        first = not any(key[0] == pid for key in recorded)
        sync(pid, outcome)
        watch = getattr(signer, "on_settle", None)
        if first and watch is not None and any(key[0] == pid for key in recorded) and not outcome.get("mined"):
            # counted, and the chain has not answered yet (pending / unknown): the signer reports what it becomes
            watch(pid, lambda settled, pid=pid: sync(pid, settled))
        return {"pw_result": outcome, "stopped_at": "pw_sign"}
    return pw_sign


def pw_contact(state: dict) -> dict:
    """Apply the approved address-book edit: exactly the payload the human approved (digest), to the active wallet."""
    from . import config, contact_edit
    prepared, approval = state["prepared"], state["approval"]
    if not approval.approved or approval.digest != digest(prepared):
        return {"pw_result": {"status": "rejected", "reason": "Nothing was changed: the edit changed after you approved "
                                                              "it. Send the request again."}, "stopped_at": "pw_contact"}
    return {"pw_result": contact_edit.apply(prepared.payload, config.active_profile()), "stopped_at": "pw_contact"}


def is_contact_edit(prepared) -> bool:
    return prepared is not None and prepared.action in CONTACT_ACTIONS.values()


def make_cancel_node(signer):
    def pw_cancel(state: dict) -> dict:
        approval = state.get("approval")
        reason = approval.reason if approval is not None and approval.reason else "not approved"
        signer.cancel(_pending_id(state), reason)
        return {"pw_result": {"status": "declined", "reason": reason}}
    return pw_cancel


def _after_approve(state: dict) -> str:
    if state["approval"].decision != "approve":
        return "pw_cancel"
    return "pw_contact" if is_contact_edit(state.get("prepared")) else "pw_sign"


def _after_cancel(state: dict) -> str:
    return "sanitize" if state["approval"].decision == "edit" else "respond"


# Kinds the owner's off-chain rules do not apply to, by design: wrap / unwrap move ETH <-> WETH inside the wallet
# (nothing leaves it; spending the WETH later is checked as ETH), and a pause only freezes the wallet (never blocked).
NO_RULE_KINDS = frozenset({"wrap", "pause"})
# Lending actions that bring money back or reduce debt: bounded on-chain by the contract's health-factor floor.
LEND_RETURNS = frozenset({"withdraw", "borrow", "repay"})


def rules_fingerprint(rules) -> str:
    """What the owner's off-chain policy is right now: the committed rules (and their version), their chain and the
    address book they resolve names with. Not the 24h ledgers: those change with every payment. A payment prepared
    under one fingerprint is not signed under another (SessionSigner.policy_version)."""
    import hashlib
    import json
    if rules is None:
        return "unavailable"
    engine = rules.engine
    body = {"version": engine.version, "chain": engine.chain_id,
            "rules": [r.to_json() for r in engine.rules],
            "contacts": {n: str(a).lower() for n, a in sorted(engine.contacts.items())}}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def make_authorizer(module):
    """SessionSigner.authorize_send: the one signing-time authorizer for every kind the signer prepares, checked
    against the rules `module()` returns NOW (the clock and the 24h totals change while a preview is open). Each kind
    gets the same check it got when prepared (executor.node): what leaves the wallet, to whom, in which asset.
    Returns why not, or None. A kind with no decision here is refused (fail closed)."""
    def authorize_send(kind, to, value_wei, chain_id, prepared):
        try:
            return decide(kind, to, value_wei, chain_id, prepared)
        except (KeyError, TypeError, ValueError, AttributeError):
            return f"Nothing was signed: the prepared {kind} transaction is incomplete, so it can't be checked."

    def decide(kind, to, value_wei, chain_id, prepared):
        from core import Address, Wei
        from signing.policy import DENIED_NO_RULE
        if kind in NO_RULE_KINDS:
            return None
        payload = getattr(prepared, "payload", None)
        call = (payload.get("call") if isinstance(payload, dict) else None) or {}
        rules = module()
        if rules is None:
            return "Nothing was signed: your spending rules are not loaded, so this can't be checked."
        if chain_id != rules.engine.chain_id:
            return (f"Nothing was sent: your spending rules are set for chain {rules.engine.chain_id}, but this payment "
                    f"is for chain {chain_id}.")

        def spend(asset, target, amount):
            asset = str(asset).upper()
            spec = chain.active()
            if spec.is_starknet:
                # Cedar's amounts are the native asset's. A token's amount is bounded on-chain by the account's
                # per-token limits (and reviewed by Stage 6); Cedar judges its recipient and time.
                if asset == spec.native_symbol:
                    v, why = rules.check_send(Address(str(target)), Wei(int(amount)), chain_id=chain_id)
                else:
                    v, why = rules.check_token_recipient(Address(str(target)), chain_id=chain_id)
                return None if v.allowed else (why or DENIED_NO_RULE)
            if asset == "USDC":
                v, why = rules.check_usdc_spend(Address(str(target)), int(amount), chain_id=chain_id)
            elif asset in ("ETH", "WETH"):
                v, why = rules.check_send(Address(str(target)), Wei(int(amount)), chain_id=chain_id)
            else:
                return f"Nothing was signed: your spending rules have no limits for {asset}, so this can't be checked."
            return None if v.allowed else (why or DENIED_NO_RULE)

        if kind == "send":
            return spend(chain.active().native_symbol, to, value_wei)
        if kind == "private":          # the vault hides the recipient: the rules see the vault as the payee
            return spend("ETH", call["vault"], call["amountWei"])
        if kind == "token":
            return spend(call["symbol"], call["to"], call["amount"])
        if kind == "swap":             # what is given up goes to the router
            return spend(call["assetIn"], call["router"], call["amountIn"])
        if kind == "lend":
            if call.get("action") in LEND_RETURNS:
                return None
            if call.get("action") != "supply":
                return f"Nothing was signed: unknown lending action {call.get('action')!r}."
            amount = call["expectedAmount"] if call.get("amount") == "max" else call["amount"]
            return spend(call["asset"], call["pool"], amount)
        if kind == "nft":              # nothing on-chain limits how often the session key mints
            v, why = rules.check_nft_mint(Address(str(call.get("owner"))), chain_id=chain_id)
            return None if v.allowed else (why or DENIED_NO_RULE)
        return f"Nothing was signed: no spending rule check is defined for {kind!r} transactions."
    return authorize_send


def make_send_authorizer(connector):
    """The authorizer over a fixed connector (kept for callers and tests that build one directly)."""
    return make_authorizer(lambda: connector.security_module)


def attach_policy_wallet(g, connector, signer, state_modules: Iterable[str]):
    """Add the PolicyWallet nodes to StateGraph `g` (which has `interpret`, `sanitize` and `respond`).
    Returns the checkpointer to compile the graph with (in-memory only)."""
    if connector is not None:
        # The rules as they are when the approval is signed: the engine points `rules_module` at its live security
        # module (rebuilt when the address book changes); otherwise this run's connector.
        current = getattr(signer, "rules_module", None) or (lambda: connector.security_module)
        signer.authorize_send = make_authorizer(current)
        signer.rules_version = lambda: rules_fingerprint(current())

    g.add_node("request_approval", timed("request_approval", request_approval_node))
    g.add_node("approve", approve_node)
    g.add_node("pw_sign", timed("pw_sign", make_sign_node(signer, connector)))
    g.add_node("pw_contact", timed("pw_contact", pw_contact))
    g.add_node("pw_cancel", timed("pw_cancel", make_cancel_node(signer)))
    g.add_conditional_edges("interpret", lambda state: "request_approval" if state.get("prepared") else END,
                            ["request_approval", END])
    g.add_edge("request_approval", "approve")
    g.add_conditional_edges("approve", _after_approve, ["pw_sign", "pw_contact", "pw_cancel"])
    g.add_conditional_edges("pw_cancel", _after_cancel, ["sanitize", "respond"])
    g.add_edge("pw_sign", END)
    g.add_edge("pw_contact", END)
    return make_checkpointer([*state_modules, "policy_wallet.agent"], _wallet_types())
