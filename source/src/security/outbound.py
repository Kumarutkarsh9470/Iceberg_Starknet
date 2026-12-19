# TUNABLE PARAMETERS
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})   # model hosts that are this computer
ENV_ALLOW_REMOTE_MODEL = "ICEBERG_ALLOW_REMOTE_MODEL"   # "1": the planner / Q-LLM Ollama may be on another machine
CLOUD_PLANNER_DEFAULT = False   # a cloud planner run needs {"cloud": {..., "consent": true}} for that run

"""One outbound-data policy (P0-1). Every place that sends text off this process asks here first; a refusal means
nothing is sent.

  destination     what may go there                                                  enforced in
  local_model     planner / Q-LLM prompts: only to a loopback Ollama, unless          llm.client._client
                  ICEBERG_ALLOW_REMOTE_MODEL=1 (then the prompts leave the computer)
  cloud_planner   the planner input after local redaction (llm.redact), only for a    iceberg_engine._cloud_planner,
                  run the user started with consent; never text the secret scan       llm.redact.RedactingChat
                  flags (the redacted payload is scanned again just before sending)
  rpc             JSON-RPC reads and signed transactions: no request text by          policy_wallet.rpc (unchanged; listed
                  construction (amounts, addresses, calldata)                         here, disclosure shows each request)
  run_records     not outbound: local disk, metadata only by default                  agent.runlog

A refusal is OutboundRefused (a ValueError): callers turn it into their own "nothing was sent" error.
"""

import os
from urllib.parse import urlsplit

from . import secret_scan


class OutboundRefused(ValueError):
    def __init__(self, destination: str, why: str):
        self.destination = destination
        super().__init__(f"{destination}: {why}; nothing was sent")


def model_host(host: str) -> str:
    """The Ollama host a model client may use: loopback, unless remote models are allowed explicitly."""
    name = (urlsplit(host if "://" in host else "http://" + host).hostname or "").lower()
    if name in LOOPBACK_HOSTS or name.startswith("127.") or os.environ.get(ENV_ALLOW_REMOTE_MODEL) == "1":
        return host
    raise OutboundRefused("local_model", f"{name or host!r} is not this computer (set {ENV_ALLOW_REMOTE_MODEL}=1 to allow it)")


def cloud_run(consent) -> None:
    """A cloud planner run: allowed only with the user's consent for this run (CLOUD_PLANNER_DEFAULT is off)."""
    if consent is not True and not CLOUD_PLANNER_DEFAULT:
        raise OutboundRefused("cloud_planner", "the cloud planner is off unless you start the run with consent")


def cloud_payload(*texts: str) -> None:
    """The exact text about to go to the cloud planner: refused if the secret scan finds anything in it."""
    kinds = sorted({k for t in texts if isinstance(t, str) for _, _, k in secret_scan.find(t)})
    if kinds:
        raise OutboundRefused("cloud_planner", "the redacted request still looks like it holds a secret ("
                              + ", ".join(kinds) + ")")
