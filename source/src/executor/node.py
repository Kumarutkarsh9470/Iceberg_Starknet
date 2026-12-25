"""Graph node: interpret. Runs the planner's plan through the Executor with the given wallet tools and
Q-LLM, and records the ExecResult in state["exec"].

Without a wallet session (tests and offline runs) every send_transaction call is routed through the
TransactionSecurityModule via via_signer(), which re-checks the rulebook at the point of execution and records a
simulated send. With the wallet the tools only PREPARE; the human approves and the session signer signs later.
"""

# TUNABLE PARAMETERS
CEDAR_CHECKED_TOOLS = frozenset({"send_transaction", "search_emails", "read_email"})
GATE_FLAGS_COVERED = {         # gate finding -> verifier warnings that already ask the user the same thing
    "RECIPIENT_UNVERIFIED": ("address_not_in_book",),
    "LOOKALIKE_ADDRESS": ("address_lookalike",),
    "TIMING_UNCLEAR": ("timing_not_applied",),
    "SCHEDULE_UNSUPPORTED": ("timing_not_applied",),
    "NOT_A_SEND": ("negated_send", "question_not_command", "send_not_requested", "reported_speech", "reported_action",
                   "hedged_request"),
    "EXTRA_PAYMENT": ("recipient_not_mentioned",),
    "CONDITION_MISMATCH": ("missing_condition", "unexpected_condition"),
}
QLLM_ACK_CODE = "untrusted_extraction"   # required ack when a send's recipient/amount came from a Q-LLM extraction
MAX_ACK_SOURCE_CHARS = 4000              # source text shown with that ack; longer text is cut with a marker

from collections.abc import Callable, Mapping
from functools import partial
from typing import TYPE_CHECKING

from core import Address, Label, Labeled, Segment, Source, Wei, chain, parse_address
from executor.check import Allowed as Allowed_, Denied as Denied_, Decision, check as _check_fn
from core.tool_specs import CONTRACT_ACTIONS
from policy_wallet.specs import PW_WRITE_TOOLS
from signing import PolicyEngine, TransactionSecurityModule
from security.runtime_screen import make_tool_screen

_PREPARING_TOOLS = frozenset({"send_transaction", *PW_WRITE_TOOLS})   # return a PreparedAction in wallet mode

from .engine import execute
from .models import ExecContext, ExtractFn, PolicyCheck, ScreenFn

if TYPE_CHECKING:
    from bridge import CedarConnector


def with_spend_rules(rules: "CedarConnector", base: PolicyCheck = _check_fn) -> PolicyCheck:
    def check_fn(fn: str, args: Mapping[str, Labeled], guard: frozenset[Label]) -> Decision:
        decision = base(fn, args, guard)
        if isinstance(decision, Denied_) or fn not in CEDAR_CHECKED_TOOLS:
            return decision
        if fn in ("search_emails", "read_email"):
            verdict = rules.is_email_action_authorized(fn)
            # A Verdict object is always truthy: read its `allowed` field (a plain bool is accepted too).
            if getattr(verdict, "allowed", verdict) is not True:
                return Denied_("I didn't read your email: your rules don't allow email access.",
                               f"Cedar denied email action {fn}")
            return Allowed_()
        verdict = rules.is_authorized(args["to"], args["amount"], caller=Label.SYSTEM, guard=guard)
        if verdict.allowed:
            return Allowed_()
        return Denied_(rules.explain(verdict), "spending rule: " + "; ".join((*verdict.reasons, *verdict.errors)))
    return check_fn


def with_capabilities(base: PolicyCheck, grant, segments) -> PolicyCheck:
    """Every call must be covered by the request's grant (security.capabilities), issued from the typed words before
    planning. A state without one (a caller that skipped the graph's grant node) gets the same grant here: it is a
    function of the typed words alone, so the planner cannot change it either way."""
    from security import capabilities
    if grant is None:
        grant = capabilities.issue(segments)

    def check_fn(fn: str, args: Mapping[str, Labeled], guard: frozenset[Label]) -> Decision:
        refused = capabilities.refusal(grant, fn, segments)
        if refused:
            return Denied_(*refused)
        return base(fn, args, guard)
    return check_fn


def via_signer(rules: "CedarConnector", wallet) -> Callable[[Address, Wei], str]:
    """Mandatory gateway: send_transaction always goes through TransactionSecurityModule."""
    def send(to: Address, amount: Wei) -> str:
        result = rules.send_native(to, amount)
        wallet.would_send.append((to, amount))
        return result
    return send


def via_policy_wallet(rules: "CedarConnector", wallet, segments, plan) -> Callable:
    """Wallet mode: the wallet_action for the wallet tools (freeze_wallet, get_wallet_limits). They run only from a
    code-built plan of the user's exact request (policy_wallet.plans.policy_plan), never from a model's plan."""
    from policy_wallet.plans import policy_plan

    def action(name: str, args: dict):
        if name in PW_WRITE_TOOLS and policy_plan(segments) != plan:
            raise ValueError("Nothing was done: I run wallet actions only when you ask for them directly, e.g. "
                             "'freeze my wallet'.")
        return wallet.action(name, args)

    return action


def wallet_asset(rules: "CedarConnector", wallet) -> Callable:
    """Wallet mode: the token tools go to the session signer after a Cedar check. The native asset is checked
    against the amount rules; a token against the recipient rules (its amount is bounded on-chain by the account's
    per-token limits). Swaps, lending, wraps and NFT mints are refused by the wallet itself
    (StarknetWalletAccount)."""
    from policy_wallet import assets
    from starknet_wallet import tokens as starknet_tokens
    from starknet_wallet.agent import number

    def check(asset: str, amount: int, target: str) -> None:
        asset, spec = asset.upper(), chain.active()
        if asset == spec.native_symbol:
            verdict = rules.is_authorized(Labeled(parse_address(target), frozenset({Label.SYSTEM})),
                                          Labeled(Wei(amount), frozenset({Label.SYSTEM})),
                                          caller=Label.SYSTEM, guard=frozenset())
            if not verdict.allowed:
                raise ValueError(rules.explain(verdict))
        else:
            verdict, explanation = rules.security_module.check_token_recipient(parse_address(target))
            if not verdict.allowed:
                raise ValueError(explanation)

    def action(name: str, args: dict):
        if name == "prepare_send_token":
            symbol = str(args["asset"]).strip().upper()
            try:
                decimals = starknet_tokens.token(chain.active().key, symbol).decimals
            except ValueError as e:
                raise ValueError(f"Nothing was sent: {e}.") from None
            check(symbol, assets.to_units(number(args["amount"], symbol), decimals), str(args["to"]))
        return wallet.asset_action(name, args)

    return action


def _no_asset_tools(name: str, args: dict):
    raise ValueError("Nothing was done: token actions need a wallet session. Log in to a wallet first.")


def make_interpret_node(wallet_factory: Callable[[], object], extract: ExtractFn | None,
                        spend_rules: "CedarConnector | None" = None, *,
                        gmail_client: object | None = None,
                        extract_email_payment: object | None = None,
                        prompt_guard: object | None = None) -> Callable[[dict], dict]:
    """A wallet account (has `policy_wallet = True`) leaves a successful plan's PreparedAction in
    state["prepared"] for the approval step; any other wallet gets a simulated send through via_signer()."""

    def interpret_node(state: dict) -> dict:
        """Reads state["pllm"].plan and state["sanitized"]. Writes state["exec"], state["wallet"]
        (+ "prepared" in wallet mode)."""
        wallet = wallet_factory()
        rules = spend_rules
        if rules is None:
            from bridge import CedarConnector
            rules = CedarConnector(TransactionSecurityModule(PolicyEngine(wallet.contacts)))
        policy_mode = getattr(wallet, "policy_wallet", False)
        check_fn = with_spend_rules(rules, partial(_check_fn, approval=True) if policy_mode else _check_fn)
        segments = state["sanitized"].segments
        check_fn = with_capabilities(check_fn, state.get("capabilities"), segments)
        plan = state["pllm"].plan
        fee = getattr(state.get("verify"), "fee_guard", None) if policy_mode else None
        if fee is not None:
            spend_check = check_fn

            def check_fn(fn, args, guard):
                # Verification restricts this plan to one trusted quote and its payment branches.
                if fn == "send_transaction":
                    guard = guard - {Label.TOOL}
                return spend_check(fn, args, guard)

        def send_with_fee_condition(ex, sid, to, amount):
            from policy_wallet.signer import FeeCondition
            condition = FeeCondition(str(ex.env[fee.to].value), ex.env[fee.amount].value.value,
                                     ex.env[fee.threshold].value.value, ex.env[fee.quote].value.value,
                                     fee.operator, sid == fee.when_true)
            return wallet.send_transaction(to, amount, fee_condition=condition)

        # Token payments are treated like native payments: the label check already limits their args to what the
        # user typed (or the address book), the account enforces its per-token limits, and the approval card shows
        # the exact call before anything is signed.
        execute_asset = wallet_asset(rules, wallet) if policy_mode else _no_asset_tools
        review_box: list[dict | None] = [None]

        advised: set[str] = set()   # verifier-style advisories raised for a token send (the verifier does not model it)

        def validate_send(ex, sid: str, to: Address, amount: Wei, token: dict | None = None):
            """Native asset: Stage 6 on (to, base units). token (a token send, amount = base units): Stage 6 when
            the layer's registry holds the token, else the recipient checks only; then the advisories a native
            payment gets from verify()."""
            review_segments, review_plan = segments, plan
            if fee is not None:
                # Stage 6 checks the chosen payment. The verifier has already bound both branches to USER spans.
                from policy_wallet.plans import fee_branch_review
                review_segments, review_plan = fee_branch_review(plan, sid)
            elif token is None:
                # Pay-the-invoice from Gmail: Stage 6 gets the payment and the email it was read from, in the
                # form of an attached document. Any other plan with email steps is refused there (MIXED_ACTIONS).
                review_segments, review_plan = email_pay_review(plan, segments, ex.calls) or (segments, plan)
            if token is not None and token["symbol"] not in _stage6_tokens(rules):
                review = _recipient_only_review(to, wallet)
            else:
                review = rules.prepare_transfer(review_segments, review_plan, [(to, amount)], ex.extractions, wallet, step=sid,
                                                **({} if token is None else {"token": token}))
            review_box[0] = review
            if review["verdict"] in ("REJECT", "CLARIFY") or not review.get("review"):
                return Denied_(review["reply"])
            if token is not None:
                from verify import advisories
                from verify.effects import AddrLit, Effect
                effect = Effect(0, sid, "send", {"to": AddrLit(str(to).lower(), 0, 0, 0), "amount": None})
                for issue in advisories.run([effect], segments, wallet.contacts):
                    advised.add(issue.code)
                    ex.flag(sid, issue.code, issue.user_message)
            for code, msg in _gate_flags(review["review"], state.get("verify"), advised):
                ex.flag(sid, code, msg)
            return Allowed_()

        pw_action = via_policy_wallet(rules, wallet, segments, plan) if policy_mode else None
        from integrations.gmail import get_gmail_client
        # False: the caller decided there is no Gmail (native engine); None: fall back to the files/env.
        active_gmail = None if gmail_client is False else (gmail_client or get_gmail_client())
        search_fn = active_gmail.search_emails if active_gmail is not None else None
        read_fn = active_gmail.read_email if active_gmail is not None else None
        extract_email_fn = extract_email_payment
        if extract_email_fn is None:
            from llm import QLLM
            extract_email_fn = QLLM().extract_email_payment

        tool_screen = make_tool_screen(prompt_guard if state.get("prompt_guard") is not None else None)
        ctx = ExecContext(
            segments=segments,
            own_address=wallet.own_address,
            contacts=wallet.contacts,
            get_balance=wallet.get_balance,
            send_transaction=wallet.send_transaction if policy_mode else via_signer(rules, wallet),
            check=check_fn,
            extract=extract,
            screen=None if state.get("prompt_guard") is None else state["prompt_guard"].extract_block,
            screen_tool_text=tool_screen,
            get_transaction_history=getattr(wallet, "transaction_history", None) if policy_mode else None,
            execute_asset=execute_asset,
            estimate_transfer_fee=getattr(wallet, "estimate_transfer_fee", None) if policy_mode else None,
            send_with_fee_condition=send_with_fee_condition if fee is not None else None,
            validate_send=validate_send if fee is not None or getattr(rules, "validate_transfers", False) else None,
            wallet_action=pw_action,
            search_emails=search_fn,
            read_email=read_fn,
            extract_email_payment=extract_email_fn,
        )
        result = execute(plan, ctx)
        update = {"exec": result, "wallet": wallet, "stopped_at": "interpret"}
        if tool_screen.flags:   # untrusted text read at runtime tripped the injection scan: the approval step asks for an ack
            from dataclasses import replace as _replace
            from security.guard import InjectionReport
            inj = state.get("injection") or InjectionReport([], "", "", "")
            update["injection"] = _replace(inj, flags=[*inj.flags, *tool_screen.flags])
        review = review_box[0]
        if review is not None:
            update["wallet_review"] = review
        if policy_mode:
            from approval.models import PreparedAction
            update["prepared"] = None   # a failed plan can still hold earlier tool results
            if result.status == "ok":
                update["prepared"] = next((c.result.value for c in result.calls
                                           if isinstance(c.result.value, PreparedAction)
                                           and (c.fn in CONTRACT_ACTIONS or c.fn in _PREPARING_TOOLS)), None)
            if update["prepared"] is None:
                wallet.discard()        # prepared by a step of a plan that then failed: never shown, never signed
            if review is not None and update.get("prepared") is not None:
                from dataclasses import replace
                from approval.models import RiskFlag
                prepared = update["prepared"]
                flags = tuple(RiskFlag(code, True, msg) for code, msg in _gate_flags(review["review"], state.get("verify"), advised))
                update["prepared"] = replace(prepared, risk_flags=prepared.risk_flags + flags)
            if update.get("prepared") is not None:
                from dataclasses import replace
                flag = qllm_source_flag(result, segments)
                if flag is not None:
                    prepared = update["prepared"]
                    update["prepared"] = replace(prepared, risk_flags=prepared.risk_flags + (flag,))
        return update

    return interpret_node


def _mail_text(mail: dict) -> str:
    """A fetched email as one text: From and Subject lines, an empty line, the body."""
    head = [f"{label}: {mail[k]}" for k, label in (("sender", "From"), ("subject", "Subject")) if mail.get(k)]
    return "\n".join(head + ["", mail["body"]]) if head else mail["body"]


def email_pay_review(plan, segments, calls):
    """(segments, plan) for the Stage 6 review of "pay the invoice in my Gmail", or None when `plan` is not that plan
    (verify.checks.email_pay_view) or no email was read.

    Stage 6 reviews a payment whose values come from content only when that content is a segment of the request.
    The email this plan fetched is appended as one more segment (source TOOL: untrusted, never the user's words)
    and the plan is given without its two email steps, each `extract` pointing at that segment. That is the form of
    a pay-the-attached-invoice request, so every Stage 6 rule that runs for an attachment runs here on the email
    text: the extracted address and amount must stand in it, and the recipient rules apply unchanged."""
    from verify.checks import email_pay_view
    view = email_pay_view(plan)
    mail = next((c.result.value for c in calls if c.fn == "read_email"), None)
    if view is None or not isinstance(mail, dict) or not isinstance(mail.get("body"), str):
        return None
    at = len(segments)
    steps = [{**{k: v for k, v in s.items() if k != "ref"}, "segment": at} if s.get("op") == "extract" else s
             for s in view["steps"]]
    return [*segments, Segment(Source.TOOL, _mail_text(mail))], {**view, "steps": steps}


def qllm_source_flag(result, segments):
    """A high RiskFlag when a send's recipient or amount came from a Q-LLM extraction: the approval card shows
    the text the Q-LLM read and the user must acknowledge it (approval.node refuses without the ack)."""
    from approval.models import RiskFlag
    sends = [c for c in result.calls if c.fn in _PREPARING_TOOLS
             and any(Label.QLLM in v.labels for v in c.args.values())]
    if not sends:
        return None
    seen = list(dict.fromkeys(e.segment for e in result.extractions if 0 <= e.segment < len(segments)))
    texts = [segments[i].text for i in seen]
    if any(e.segment < 0 for e in result.extractions):   # read from a fetched email (an extract step with a ref)
        for c in result.calls:
            mail = c.result.value if c.fn == "read_email" else None
            if isinstance(mail, dict) and isinstance(mail.get("body"), str):
                texts.append(_mail_text(mail))
    content = "\n\n---\n\n".join(texts)
    if len(content) > MAX_ACK_SOURCE_CHARS:
        content = content[:MAX_ACK_SOURCE_CHARS] + "\n[... cut: the rest is not shown]"
    fields = sorted(k for c in sends for k, v in c.args.items() if Label.QLLM in v.labels)
    detail = (f"The {' and '.join(fields)} of this payment were read from an email or document by the extraction "
              "model. I have read that text below and it is what I want to pay.")
    return RiskFlag(QLLM_ACK_CODE, True, detail, content or "(source text unavailable)")


def _stage6_tokens(rules) -> frozenset[str]:
    """Tokens the Stage 6 registry can review on the rules' chain."""
    from access_layer.world import REGISTRY
    return frozenset(REGISTRY.get(rules.security_module.engine.chain_id, {}))


def _recipient_only_review(to: Address, wallet) -> dict:
    """Review for a token Stage 6 cannot model: the recipient checks it runs on every transfer. A lookalike of a
    saved or previously paid address is refused (R8); a recipient never paid before is flagged (R15)."""
    from access_layer.check_core import REASON
    from access_layer.helpers import lookalike, same_addr, short
    addr = str(to)
    paid = [h["to"] for h in (wallet.payment_history() if hasattr(wallet, "payment_history") else []) if h.get("authorised")]
    book = [str(a) for a in wallet.contacts.values()]
    if not any(same_addr(addr, a) for a in book) and any(lookalike(addr, k) for k in book + paid):
        return {"verdict": "REJECT", "review": None, "reply": REASON["LOOKALIKE_ADDRESS"], "rules": []}
    raised = []
    if not any(same_addr(addr, a) for a in paid) and not same_addr(addr, getattr(wallet, "own_address", None)):
        raised.append({"id": "R15", "code": "FIRST_TIME_RECIPIENT", "say": True,
                       "msg": f"no confirmed payment to {short(addr)} before: step-up approval"})
    return {"verdict": "FLAG" if raised else "ALLOW", "reply": "", "rules": [],
            "review": {"to": addr, "flags": [r["msg"] for r in raised], "raised": raised}}


def _gate_flags(review: dict, verify, advised_codes=()) -> list[tuple[str, str]]:
    """(code, plain sentence) per transfer-gate finding the user must acknowledge.

    The code carries the gate's rule id and reason code ("validation_R15_FIRST_TIME_RECIPIENT") so debug views can
    show them; the sentence is what the approval card shows. A finding a verifier advisory already raised is dropped.
    """
    advised = {w.code for w in getattr(verify, "warnings", None) or ()} | set(advised_codes)
    raised = review.get("raised") or [{}] * len(review["flags"])
    out: dict[str, str] = {}
    for i, (msg, r) in enumerate(zip(review["flags"], raised)):
        if advised.intersection(GATE_FLAGS_COVERED.get(r.get("code"), ())):
            continue
        tag = [str(x) for x in (r.get("id"), r.get("code")) if x] or [str(i)]
        out["_".join(["validation", *tag])] = msg
    return list(out.items())
