# TUNABLE PARAMETERS
DEFAULT_SLIPPAGE_BPS = 50
MAX_CONTACT_WORDS = 4      # multi-word address-book names ("john doe") in token sends

"""Deterministic plans for standalone wallet requests (balances, history, token actions, swaps).

The planner tries these first: a request that matches exactly is turned into a plan by code, with no model
call. Anything else goes to the P-LLM. Plans are still checked by the executor and the policy."""

import re
from collections.abc import Sequence

from core import MAX_WHOLE_DIGITS, Segment, Source, chain


def max_slippage_bps() -> int:
    """The largest slippage limit the PolicyWallet signer builds (policy_wallet.assets.MAX_SLIPPAGE_BPS)."""
    from policy_wallet.assets import MAX_SLIPPAGE_BPS
    return MAX_SLIPPAGE_BPS

_NUMBER = r"(?P<amount>[0-9]+(?:\.[0-9]+)?)"


def send_tokens(spec: chain.ChainSpec | None = None) -> tuple[str, ...]:
    """Lowercase symbols of the tokens prepare_send_token sends on the chain's wallet: the native asset is not one.
    Ethereum (the PolicyWallet's registry): usdc, weth; Starknet (the IcebergAccount's pinned tokens): eth."""
    spec = spec or chain.active()
    if spec.is_starknet:
        from starknet_wallet import tokens
        native = tokens.native(spec.key)
        return tuple(t.symbol.lower() for t in tokens.TOKENS[spec.key].values() if t != native)
    from policy_wallet import assets
    registry = assets.for_chain(spec.cedar_chain_id)
    return () if registry is None else tuple(symbol.lower() for symbol in registry.tokens)


def _alternation(words) -> str:
    """words as a regex alternation; a pattern that never matches when there are none."""
    return "|".join(words) or "(?!)"


def _address(spec: chain.ChainSpec, digits: str = "0-9a-f") -> str:
    """An address typed in a request: 0x + 40 hex digits on Ethereum, 0x + 50 to 64 on Starknet."""
    lo, hi = spec.min_text_digits, spec.max_text_digits
    return f"0x[{digits}]{{{lo}}}" if lo == hi else f"0x[{digits}]{{{lo},{hi}}}"


def _networks(spec: chain.ChainSpec) -> str:
    """The chain's own names in a request ("on sepolia")."""
    return "|".join(re.escape(n).replace(r"\ ", r"\s+") for n in spec.text_names)


def _balance_item(spec: chain.ChainSpec) -> str:
    assets = _alternation((*send_tokens(spec), spec.native_symbol.lower()))     # Ethereum: usdc|weth|eth
    return rf"(?:my\s+)?\b(?:{assets})\b(?:\s+balances?)?"


_BALANCE_REQUEST = chain.spec_pattern(lambda s: (
    r"(?:please\s+)?(?:(?:what(?:['’]?s|\s+(?:is|are))|show(?:\s+me)?|check|get)\s+)?"
    rf"(?P<items>{_balance_item(s)}(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+){_balance_item(s)})*)"
    rf"(?:\s+on\s+(?:{_networks(s)}))?[?.!]?"), re.IGNORECASE)


def _rules(spec: chain.ChainSpec) -> tuple:
    tokens = _alternation(send_tokens(spec))
    # Where the chain has no swaps, a swap between any assets it names still becomes a swap plan, which the
    # wallet refuses (its capabilities): never left to the model to reread as something else.
    swap_assets = ("usdc|weth|eth" if "swap" in spec.capabilities
                   else _alternation(re.escape(w) for w in sorted(spec.whole_asset_words, key=len, reverse=True)))
    return (
        ("prepare_send_token", rf"send {_NUMBER} (?P<asset>{tokens}) to (?P<to>{_address(spec)}|[a-z][a-z0-9_-]*"
                               rf"(?: [a-z][a-z0-9_-]*){{0,{MAX_CONTACT_WORDS - 1}}})"),
        ("prepare_wrap_eth", rf"wrap {_NUMBER} eth(?: into weth)?"),
        ("prepare_unwrap_weth", rf"unwrap {_NUMBER} weth(?: into eth)?"),
        ("swap", rf"(?P<mode>quote (?:a )?swap|swap) "
                 rf"{_NUMBER} (?P<asset_in>{swap_assets}) (?:for|to|into) (?P<asset_out>{swap_assets})"
                 r"(?: with (?P<slippage>[0-9]{1,3}) bps slippage)?"),
    )


_RULES = chain.spec_seq(_rules)


def _balance_steps(source: str, segment: int, offset: int) -> list[dict]:
    request = _BALANCE_REQUEST.fullmatch(source)
    if request is None or not re.search(r"\bbalances?\b", request["items"], re.IGNORECASE):
        return []
    tokens, native = send_tokens(), chain.active().native_symbol.lower()
    items = {}
    for match in re.finditer(rf"\b(?:{_alternation((*tokens, native))})\b", request["items"], re.IGNORECASE):
        items.setdefault(match[0].lower(), match)
    if not (items.keys() & set(tokens)):
        return []  # Standalone native-asset requests (ETH; STRK) retain the existing balance workflow.
    steps = []
    for asset, match in items.items():
        if asset == native:
            fn, args = "get_balance", {"address": {"self": True}}
        else:
            start = offset + request.start("items") + match.start()
            fn, args = "get_token_balance", {"asset": {"span": {
                "segment": segment, "start": start, "end": start + len(match[0]), "text": match[0],
            }}}
        steps.append({"id": f"{asset}_balance", "op": "call", "fn": fn, "args": args})
    return steps


def _user_request(segments: Sequence[Segment]) -> tuple[int, str, int] | None:
    user = [(i, segment.text) for i, segment in enumerate(segments) if segment.source is Source.USER]
    if len(user) != 1:
        return None
    index, source = user[0]
    text = source.lstrip()
    return index, text.rstrip(), len(source) - len(text)


def _rule_match(text: str) -> tuple[str, re.Match] | None:
    for tool, pattern in _RULES:
        match = re.fullmatch(r"(?:please )?" + pattern + r"[?.!]?", text, re.IGNORECASE)
        if match is not None:
            return tool, match
    return None


def amount_problem(amount: str) -> str | None:
    if len(amount.split(".")[0].lstrip("0") or "0") > MAX_WHOLE_DIGITS:
        return f"The amount {amount} is too large."
    if not any(c in "123456789" for c in amount):
        return "The amount must be more than 0."
    return None


def asset_request_problem(segments: Sequence[Segment]) -> str | None:
    """Why a request that matches a token/swap shortcut cannot be run as written, or None. The planner asks
    the user instead of building the plan (the shortcut skips the model, so its inputs are checked here)."""
    request = _user_request(segments)
    found = _rule_match(request[1]) if request else None
    if found is None:
        return None
    tool, match = found
    fields = match.groupdict()
    if problem := amount_problem(fields["amount"]):
        return problem
    if tool == "swap":
        if fields["asset_in"].lower() == fields["asset_out"].lower():
            return f"A swap needs two different assets; you named {fields['asset_in'].upper()} twice."
        cap = max_slippage_bps()
        if fields["slippage"] is not None and not 1 <= int(fields["slippage"]) <= cap:
            return f"Choose a slippage limit from 1 to {cap} bps."
    return None


def asset_plan(segments: Sequence[Segment]) -> dict | None:
    request = _user_request(segments)
    if request is None:
        return None
    index, text, offset = request
    if steps := _balance_steps(text, index, offset):
        return {"kind": "plan", "steps": steps}
    if (found := _rule_match(text)) is not None and asset_request_problem(segments) is None:
        tool, match = found
        fields = match.groupdict()

        def span(field):
            return {"span": {"segment": index, "start": offset + match.start(field),
                             "end": offset + match.end(field), "text": fields[field]}}

        def call(step_id, name, args):
            return {"id": step_id, "op": "call", "fn": name, "args": args}

        steps = []
        args = {field: span(field) for field in ("asset", "asset_in", "asset_out", "amount") if field in fields}
        if tool == "prepare_send_token":
            direct = fields["to"].lower().startswith("0x")
            steps.append({"id": "recipient", "op": "address" if direct else "contact",
                          "value" if direct else "name": span("to")})
            args["to"] = {"ref": "recipient"}
        if tool == "swap":
            steps.append(call("quote", "get_swap_quote", args))
            if fields["mode"].lower() == "swap":
                steps.append(call("action", "prepare_swap", {"quote": {"ref": "quote"},
                              "max_slippage_bps": {"const": int(fields["slippage"] or DEFAULT_SLIPPAGE_BPS)}}))
        else:
            steps.append(call("asset", tool, args))
        return {"kind": "plan", "steps": steps}
    return None


_HISTORY_REQUEST = chain.spec_pattern(lambda s: (
    r"(?:please\s+)?(?:(?:can|could|would)\s+you\s+)?"
    r"(?:(?P<verb>show(?: me)?|get(?: me)?|find|fetch|list|retrieve|check|display|give me|what(?:['’]s| is| was))\s+)?"
    rf"(?P<object>(?:my\s+)?(?:last\s+|latest\s+|recent\s+|past\s+)?(?:(?:{_networks(s)})\s+)?"
    r"(?:transaction history|transactions?|transfers?|wallet activity))"
    rf"(?:\s+(?:for|of)\s+(?:my (?:wallet|account)|(?P<address>{_address(s)})))?"
    rf"(?:\s+on\s+(?:{_networks(s)}))?[?.!]*"), re.IGNORECASE | re.ASCII)


def history_plan(segments: Sequence[Segment]) -> dict | None:
    """Handle a standalone, trusted history request through the same validated tool plan."""
    user = [(i, segment.text) for i, segment in enumerate(segments) if segment.source is Source.USER]
    if len(user) != 1:
        return None
    segment, text = user[0]
    match = _HISTORY_REQUEST.fullmatch(text.strip())
    if match is None or (match["verb"] is None and match["object"].lower() in {"transaction", "transfer"}):
        return None
    address = match["address"]
    operand = {"self": True}
    steps = []
    if address:
        start = text.index(address)
        steps.append({"id": "wallet", "op": "address", "value": {"span": {
            "segment": segment, "start": start, "end": start + len(address), "text": address,
        }}})
        operand = {"ref": "wallet"}
    steps.append({"id": "history", "op": "call", "fn": "get_transaction_history", "args": {"address": operand}})
    return {"kind": "plan", "steps": steps}


def email_plan(segments: Sequence[Segment]) -> dict | None:
    user = [(i, segment.text) for i, segment in enumerate(segments) if segment.source is Source.USER]
    if len(user) != 1:
        return None
    text = user[0][1].strip()

    # Reject on-chain balance queries so get_balance / Example 8 handle them
    if re.search(r"\bbalances?\b", text, re.IGNORECASE):
        return None

    # Reject imperative transfer commands or mixed read+write requests
    if re.search(r"\b(?:and\s+)?(?:pay\s+it|send\s+it|transfer\s+it)\b", text, re.IGNORECASE):
        return None
    if re.search(r"^(?:please\s+)?(?:pay|send|transfer)\b", text, re.IGNORECASE):
        return None
    if re.search(r"\b(?:pay|send|transfer)\s+(?:the\s+)?(?:invoice|bill|amount|funds|money)\b", text, re.IGNORECASE) and not re.search(r"\b(?:how\s+much|what)\b", text, re.IGNORECASE):
        return None

    # Explicit PDF references must resolve only to attachments identified by ingress.
    is_pdf = bool(re.search(r"\bpdfs?\b", text, re.IGNORECASE))
    is_mail = bool(re.search(r"\b(?:email|mail)\b", text, re.IGNORECASE))
    is_invoice = bool(re.search(r"\b(?:invoice|bill)\b", text, re.IGNORECASE))
    is_read = bool(re.search(r"\b(how\s+much|what(?:['’]?s|\s+is)?|who(?:m)?|which\s+address|details|check|read|show)\b", text, re.IGNORECASE))
    if is_pdf:
        # Keep multi-source and potentially mutating requests on the normal planning path.
        if is_mail or re.search(r"\b(?:pay|send|transfer|approve|sign|execute|withdraw|swap)\b", text, re.IGNORECASE):
            return None
        is_read = is_read or bool(re.search(r"\bextract\b", text, re.IGNORECASE))
        attached = [i for i, s in enumerate(segments) if s.source is Source.DOCUMENT and s.format == "pdf"]
    else:
        attached = [i for i, s in enumerate(segments) if s.source in (Source.DOCUMENT, Source.PASTED)]
    if not (is_read and (is_pdf or is_mail or is_invoice)):
        return None

    if attached:
        idx = _pick_attachment(text, attached)
        if idx is None:
            return None
        return {
            "kind": "plan",
            "steps": [
                {
                    "id": "ext",
                    "op": "extract",
                    "segment": idx,
                    "field": "payment_details",
                    "question": ("Extract recipient name, wallet address, amount, and currency from this PDF."
                                 if is_pdf else "Extract recipient name, wallet address, amount, and currency from this email or invoice."),
                },
                {
                    "id": "out",
                    "op": "call",
                    "fn": "display_extraction",
                    "args": {"data": {"ref": "ext"}},
                },
            ],
        }

    return None


_ORDINALS = {"first": 0, "1st": 0, "second": 1, "2nd": 1, "third": 2, "3rd": 2, "fourth": 3, "4th": 3,
             "last": -1}


def _pick_attachment(text: str, indexes: list[int]) -> int | None:
    """The attachment the user means: the only one, or the one an ordinal names ("the second invoice").
    None when several are attached and the text does not say which one (or names one that is not there)."""
    words = {w for w in re.findall(r"[a-z0-9]+", text.lower()) if w in _ORDINALS}
    if len(indexes) == 1:
        return indexes[0] if words <= {"first", "1st", "last"} else None
    if len(words) != 1:
        return None
    k = _ORDINALS[words.pop()]
    return indexes[k] if -len(indexes) <= k < len(indexes) else None


def unavailable_request(segments: Sequence[Segment]) -> str | None:
    """Why the user's own words ask for something this chain does not offer, or None: a privacy word
    ("privately send 1 strk to bob") where the chain has no private payments. Such a request is refused before
    planning, so it can never come back as a public send."""
    from policy_wallet.plans import PRIVACY_WORDS
    if chain.has("private"):
        return None
    words = rf"\b(?:{'|'.join(PRIVACY_WORDS)})\b"
    if any(s.source is Source.USER and re.search(words, s.text, re.IGNORECASE) for s in segments):
        return f"Nothing was done: private payments are not available on {chain.active().name} in this version."
    return None


def direct_plan(segments: Sequence[Segment]) -> dict | None:
    """A code-built plan for a standalone wallet request, or None to ask the model.
    PolicyWallet requests ("privately send ...", "freeze my wallet") are matched first: a request for privacy
    must never fall through to the model and come back as a public send."""
    from policy_wallet.plans import policy_plan
    return (policy_plan(segments) or asset_plan(segments) or history_plan(segments) or email_plan(segments))


def reviewed_transfer_plan(segments: Sequence[Segment], reviewed: str) -> dict:
    """Compile only the exact transfer submitted via the conversation review control."""
    if len(segments) != 1 or segments[0].source is not Source.USER or segments[0].text != reviewed:
        raise ValueError("Nothing was sent: the request changed after you reviewed it. Review the draft again.")
    token_plan = asset_plan(segments)
    if token_plan and token_plan["steps"][-1].get("fn") == "prepare_send_token":
        return token_plan
    if problem := asset_request_problem(segments):
        raise ValueError(problem)
    native = chain.active().native_symbol
    match = re.fullmatch(rf"send (?P<amount>[0-9]+(?:\.[0-9]+)? {native}) to "
                         rf"(?P<recipient>{_address(chain.active(), '0-9a-fA-F')}|[A-Za-z][A-Za-z0-9 _-]{{0,63}})",
                         reviewed)
    if match is None:
        assets = [native, *(t.upper() for t in send_tokens())]   # "an ETH, USDC or WETH transfer"; "a STRK or ETH ..."
        listed = ", ".join(assets[:-1]) + " or " + assets[-1]
        raise ValueError(f"Nothing was sent: the draft must be {chain.a_native().split()[0]} {listed} transfer.")
    if problem := amount_problem(match["amount"][: -(len(native) + 1)]):
        raise ValueError(problem)

    def span(field):
        start, end = match.span(field)
        return {"span": {"segment": 0, "start": start, "end": end, "text": match[field]}}

    direct = match["recipient"].lower().startswith("0x")
    return {"kind": "plan", "steps": [
        {"id": "recipient", "op": "address" if direct else "contact", "value" if direct else "name": span("recipient")},
        {"id": "amount", "op": "amount", "value": span("amount"), "unit": native},
        {"id": "transfer", "op": "call", "fn": "send_transaction",
         "args": {"to": {"ref": "recipient"}, "amount": {"ref": "amount"}}},
    ]}
