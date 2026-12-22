"""The planner on a cloud model, paid with an unlinkable API key (the Cloud key demo, unlinkable_api/).

The key was minted for this device by the group's minters and fetched into the device's member wallet
(`device.mjs use --no-ask`). Each planner call runs `device.mjs chat`: the member CLI sends the planner's system
prompt, its input and the plan JSON schema to OpenRouter with that key, through Tor when the device uses it.

The engine does not use the ChatFn from cloud_chat bare: iceberg_engine._cloud_planner wraps it in
llm.redact.RedactingChat, so OpenRouter gets the planner input after local redaction. Replaced by placeholders:
the contacts the request mentions ([CONTACT_n]; the rest of the address book is dropped), wallet addresses, keys,
e-mails, phone / card / IBAN numbers, IPs and API tokens, and the person, organization and place names the local
model (the P-LLM's Ollama) finds.
Still sent in clear: the planner's system prompt and schema, the rest of the request wording (amounts, token
symbols, verbs), the date, segment indexes and sources (never untrusted content), and any name the local model
misses. If the local model fails, nothing is sent. OpenRouter does not see which member asked.
Only the planner moves to the cloud: the Q-LLM, the checker and the wallet stay on this computer.
"""

# TUNABLE PARAMETERS
CLOUD_MODEL = "openai/gpt-4o-mini"     # OpenRouter model id; must support structured outputs (json_schema)
CLOUD_MODELS = ("openai/gpt-4o-mini", "openai/gpt-4.1-mini", "openai/gpt-4.1", "openai/gpt-5-mini")
                                       # the models a run may pick: OpenAI models with strict structured outputs.
                                       # The request sets provider.require_parameters (member/src/ask.ts), so a model
                                       # or provider without them fails with an error instead of answering free-form.
STRICT_UNSUPPORTED = ("minLength", "maxLength")   # keywords strict mode refuses: dropped from the schema SENT only;
                                                  # the planner still checks the reply against its full schema
CALL_TIMEOUT_S = 180                   # one planner call: wallet unlock + Tor circuit + the model's answer
MAX_REPLY_CHARS = 200_000              # a longer stdout is refused, not parsed
MAX_PASSWORD_CHARS = 1024
ERROR_TAIL_CHARS = 300                 # last characters of the device script's error shown to the user
WRAP_KEY = "reply"                     # the planner schema is sent nested under this key (see _wrap)
PROGRESS_PREFIX = "@@"                 # device.mjs progress lines on stdout: @@{"step","state","detail"}

import json
import os
import subprocess
from pathlib import Path

import app_paths

from .client import ChatFn, PLLMUnavailable

REPO_ROOT = app_paths.app_root()
DEVICE_SCRIPT = REPO_ROOT / "unlinkable_api" / "e2e" / "device.mjs"


def check_device(folder: str) -> Path:
    """The device folder, if it has joined a group (config.json and group.json). Raises ValueError otherwise."""
    path = Path(folder)
    if not path.is_absolute():
        raise ValueError("the device folder must be an absolute path")
    if not (path / "config.json").is_file() or not (path / "group.json").is_file():
        raise ValueError("this device has not joined a group: set it up on the Cloud key page first")
    return path


def _wrap(schema: dict) -> tuple[dict, bool]:
    """OpenAI structured outputs need an object at the top of the schema; the planner's is an anyOf of the plan,
    clarify and refuse shapes (OpenRouter: "HTTP status 400 Provider returned error"). Such a schema is sent nested
    under one property and the reply unwrapped. The planner still validates the reply against its own schema."""
    if not schema or (schema.get("type") == "object" and "anyOf" not in schema and "oneOf" not in schema):
        return schema, False
    return {"type": "object", "properties": {WRAP_KEY: schema}, "required": [WRAP_KEY], "additionalProperties": False}, True


def _strict(schema: dict) -> tuple[dict, frozenset[str]]:
    """The schema in the form strict structured outputs accept: every property listed in `required` (an optional one
    becomes "this or null") and no STRICT_UNSUPPORTED keyword. Returns it and the names of the properties made
    nullable, whose nulls _decode drops again so the planner sees the reply its own schema describes."""
    optional: set[str] = set()
    nullable: set[str] = set()       # properties already allowed to be null: their nulls are real values

    def allows_null(sub) -> bool:
        return isinstance(sub, dict) and ("null" in (sub["type"] if isinstance(sub.get("type"), list) else [sub.get("type")])
                                          or any(allows_null(x) for x in sub.get("anyOf", ())))

    def go(node):
        if isinstance(node, list):
            return [go(x) for x in node]
        if not isinstance(node, dict):
            return node
        out = {k: go(v) for k, v in node.items() if k not in STRICT_UNSUPPORTED and k != "properties"}
        if isinstance(node.get("properties"), dict):
            required = set(node.get("required") or ())
            props = {}
            for name, sub in node["properties"].items():
                if allows_null(sub):
                    nullable.add(name)
                props[name] = go(sub)
                if name not in required:
                    optional.add(name)
                    props[name] = {"anyOf": [props[name], {"type": "null"}]}
            out["properties"] = props
            out["required"] = list(node["properties"])
        return out

    sent = go(schema)
    return sent, frozenset(optional - nullable)


def _drop_nulls(obj, names: frozenset[str]):
    if isinstance(obj, list):
        return [_drop_nulls(x, names) for x in obj]
    if isinstance(obj, dict):
        return {k: _drop_nulls(v, names) for k, v in obj.items() if not (v is None and k in names)}
    return obj


def _decode(reply: str, wrapped: bool, optional: frozenset[str]) -> str:
    """The reply as the planner's own schema describes it: unwrapped (see _wrap), the strict-mode nulls dropped."""
    try:
        obj = json.loads(reply)
    except ValueError:
        return reply                      # left to the planner's own parsing and its error message
    if wrapped and isinstance(obj, dict) and set(obj) == {WRAP_KEY}:
        obj = obj[WRAP_KEY]
    elif not optional:
        return reply
    return json.dumps(_drop_nulls(obj, optional), ensure_ascii=False)


def failure(stdout: str, stderr: str) -> str:
    """Why device.mjs failed: its `@@` fail line (the member CLI's own `error:` message), else the last stderr line
    that is not part of a stack trace (`at …`, `Node.js vX`)."""
    for line in reversed((stdout or "").splitlines()):
        if line.startswith(PROGRESS_PREFIX):
            try:
                e = json.loads(line[len(PROGRESS_PREFIX):])
            except ValueError:
                continue
            if e.get("state") == "fail" and e.get("detail"):
                return str(e["detail"])
    lines = [l.strip() for l in (stderr or stdout or "").splitlines() if l.strip()]
    plain = [l for l in lines if not l.startswith("at ") and not l.startswith("Node.js v")]
    return (plain or lines or ["failed"])[-1]


def cloud_chat(folder: str, password: str, model: str = CLOUD_MODEL) -> ChatFn:
    """A planner ChatFn that answers each call with the newest key in this device's member wallet."""
    if model not in CLOUD_MODELS:
        raise ValueError(f"cloud model must be one of {', '.join(CLOUD_MODELS)}")
    device = check_device(folder)
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_CHARS:
        raise ValueError("the device password is missing")

    def chat(system: str, user: str, schema: dict) -> str:
        node = app_paths.node_bin()
        if node is None:
            raise PLLMUnavailable("planner (cloud): Node.js is not installed")
        sent, wrapped = _wrap(schema)
        sent, optional = _strict(sent) if sent else (sent, frozenset())
        call = json.dumps({"system": system, "user": user, "schema": sent}, ensure_ascii=False)
        # The password goes in the environment (never an argument: other processes can read arguments).
        env = {**os.environ, "DEVICE_PASSWORD": password}
        try:
            out = subprocess.run([node, str(DEVICE_SCRIPT), "chat", "--dir", str(device), "--model", model],
                                 cwd=DEVICE_SCRIPT.parent.parent, input=call, capture_output=True, text=True,
                                 encoding="utf-8", timeout=CALL_TIMEOUT_S, env=env, check=False)
        except subprocess.TimeoutExpired:
            raise PLLMUnavailable(f"planner (cloud): no answer within {CALL_TIMEOUT_S}s") from None
        except OSError as e:
            raise PLLMUnavailable(f"planner (cloud): could not start the device script ({type(e).__name__})") from None
        if out.returncode != 0:
            raise PLLMUnavailable(f"planner (cloud): {failure(out.stdout, out.stderr)[-ERROR_TAIL_CHARS:]}")
        if len(out.stdout) > MAX_REPLY_CHARS:
            raise PLLMUnavailable("planner (cloud): the reply is too long")
        return _decode(out.stdout, wrapped, optional)

    return chat
