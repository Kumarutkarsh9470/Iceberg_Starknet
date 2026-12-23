# TUNABLE PARAMETERS
FALLBACK_TO_LOCAL = True        # a cloud planner call that fails (no answer, key used up or expired, provider error,
                                # a secret left after redaction) is planned on this computer for the rest of that run
FAILURE_CHARS = 300             # characters of the cloud failure kept in the notice and the run record

"""Which model plans: this computer's (the default) or a cloud model paid with the device's unlinkable key.

One setting for the session (`op_planner_set`), used by every planner the engine builds: the first plan, the
re-plan after a question is answered, and the reviewed-draft run (`make`). Before this, only the Cloud key page's
one-off run used the cloud; an answer to that run's question was planned locally.

What does not change with the source: routing, the Q-LLM, the checker, Stage 6 and the wallet run on this computer;
the planner input is redacted first (llm.redact.RedactingChat) and scanned again right before it leaves
(security.outbound.cloud_payload); the user's consent is needed to turn the cloud on (security.outbound.cloud_run).

Private mode always plans on this computer: its prompt holds the private recipients' names.

A failing cloud call never stops a run when FALLBACK_TO_LOCAL is on: the rest of the run is planned locally (always
allowed, and more private), the run says so ("note" event) and its record keeps why (`planner_provider.fallback`).
Every planner, cloud or local, goes through the same checker, so the fallback changes which model planned, not what
may be signed.
"""

import threading

_lock = threading.Lock()
_cloud: dict | None = None      # {"dir", "password", "model"}; None: plan on this computer


class FallbackChat:
    """The cloud ChatFn, and after its first failure the local one for the rest of the run."""

    def __init__(self, primary, fallback):
        self.primary, self.fallback = primary, fallback
        self.failed: str | None = None
        self.on_fallback = None   # set by execute(): emits the run's notice

    def __call__(self, system: str, user: str, schema: dict) -> str:
        from llm.client import PLLMUnavailable
        if self.failed is None:
            try:
                return self.primary(system, user, schema)
            except PLLMUnavailable as e:
                if not FALLBACK_TO_LOCAL:
                    raise
                self.failed = str(e)[:FAILURE_CHARS]
                if self.on_fallback is not None:
                    self.on_fallback(self.failed)
        return self.fallback(system, user, schema)


def set_local() -> dict:
    global _cloud
    with _lock:
        _cloud = None
    return state()


def set_cloud(folder: str, password: str, model: str | None, consent) -> dict:
    """Plan with the cloud model from now on. Raises security.outbound.OutboundRefused without consent and ValueError
    for a device that has not joined a group, a missing password or a model not in llm.cloud.CLOUD_MODELS."""
    global _cloud
    from llm.cloud import CLOUD_MODEL, cloud_chat
    from security import outbound
    outbound.cloud_run(consent)
    model = model or CLOUD_MODEL
    cloud_chat(folder, password, model)   # validates the folder, the password and the model; sends nothing
    with _lock:
        _cloud = {"dir": folder, "password": password, "model": model}
    return state()


def state() -> dict:
    """What the UI shows (never the password)."""
    with _lock:
        c = _cloud
    if c is None:
        return {"source": "local"}
    return {"source": "cloud", "model": c["model"], "dir": c["dir"]}


def cloud_planner(folder: str, password: str, model: str):
    """A PLLM on the cloud model (with the local fallback), carrying `record_provider` for the run record."""
    from llm import PLLM, ollama_chat
    from llm.cloud import cloud_chat
    from llm.planner import ROUTE_INTENTS
    from llm.redact import RedactingChat
    # The local model routes the request and lists names to mask; only the redacted input leaves (llm.redact).
    redacting = RedactingChat(cloud_chat(folder, password, model), ollama_chat)
    chat = FallbackChat(redacting, ollama_chat)
    planner = PLLM(chat=chat, route_chat=ollama_chat if ROUTE_INTENTS else False)
    _attach(planner, model, redacting, chat)
    return planner


def make(*, private: bool = False, **kwargs):
    """A planner from the session's source. kwargs go to PLLM (questions, previous_plan, reviewed_transfer)."""
    from llm import PLLM
    with _lock:
        c = None if private else _cloud
    if c is None:
        return PLLM(**kwargs)
    base = cloud_planner(c["dir"], c["password"], c["model"])
    planner = PLLM(chat=base.chat, route_chat=base.route_chat, **kwargs)
    planner.record_provider = base.record_provider
    return planner


def _attach(planner, model: str, redacting, chat: FallbackChat) -> None:
    def record_provider(record: dict) -> None:   # History shows which planner made the plan and what it was sent
        record["planner_provider"] = {"kind": "cloud", "model": model, "key": "unlinkable (Cloud key)",
                                      "router": "local", "redacted": True, "sent": redacting.sent,
                                      **({"fallback": {"to": "local", "why": chat.failed}} if chat.failed else {})}
    planner.record_provider = record_provider
