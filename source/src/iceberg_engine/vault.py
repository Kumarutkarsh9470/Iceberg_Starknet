# TUNABLE PARAMETERS
VAULT_DIR = "vault"          # under the PolicyWallet data root: one sealed file per PC account (<account tag>.json)
MAX_LABEL_CHARS = 64
MAX_VALUE_CHARS = 8192       # a keystore file fits; a document does not
MAX_ENTRIES = 50

"""The secret-entry channel (P0-1): a place for a secret that never enters a model's context.

Text typed or pasted into a request goes to the planner, so the sanitizer refuses a secret there. A secret the user
wants to keep goes here instead: sealed with the logged-in PC account's data key, listed by label only, and shown
again only after the account password is entered (vault.reveal). Nothing here is passed to a run, a model, a log or
a run record; the values never appear in any reply except vault.reveal's.

Ops (the logged-in PC account's own vault, checked inside):
  vault.list                      -> {"entries": [{label, kind, chars, added}]}
  vault.put {label, value}        -> the list (a label already there is replaced)
  vault.delete {label}            -> the list
  vault.reveal {label, password}  -> {"label", "value"}
"""

import json
import time
from pathlib import Path

import at_rest

from . import EngineError, _str


def _path() -> Path:
    from policy_wallet import config
    tag = at_rest.account_tag()
    if tag is None:
        raise EngineError("forbidden", "Log in to a PC account first: secrets are sealed with its key.")
    return Path(config.root()) / VAULT_DIR / f"{tag}.json"


def _load() -> dict[str, dict]:
    try:
        data = json.loads(at_rest.read_text(_path()))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise EngineError("unreadable", f"the secret box could not be read: {type(e).__name__}") from None
    return data if isinstance(data, dict) else {}


def _save(entries: dict[str, dict]) -> None:
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    at_rest.write_text(path, json.dumps(entries))


def _listing(entries: dict[str, dict]) -> dict:
    return {"entries": [{"label": k, "kind": v.get("kind"), "chars": len(v.get("value") or ""), "added": v.get("added")}
                        for k, v in sorted(entries.items())]}


def _label(params: dict) -> str:
    label = _str(params, "label", max_len=MAX_LABEL_CHARS).strip()
    if not label:
        raise EngineError("bad_request", "label must not be empty")
    from security import secret_scan
    if secret_scan.find(label):
        raise EngineError("bad_request", "the label looks like a secret itself: name it instead (for example \"old MetaMask\")")
    return label


def op_list(params: dict, event) -> dict:
    return _listing(_load())


def op_put(params: dict, event) -> dict:
    from security import secret_scan
    label = _label(params)
    value = params.get("value")
    if not isinstance(value, str) or not value.strip():
        raise EngineError("bad_request", "value must be a non-empty string")
    if len(value) > MAX_VALUE_CHARS:
        raise EngineError("bad_request", f"value is longer than {MAX_VALUE_CHARS} characters")
    entries = _load()
    if label not in entries and len(entries) >= MAX_ENTRIES:
        raise EngineError("bad_request", f"the secret box holds at most {MAX_ENTRIES} entries")
    kinds = sorted({k for _, _, k in secret_scan.find(value)})
    entries[label] = {"value": value, "kind": " + ".join(kinds) or "other", "added": int(time.time())}
    value = None
    _save(entries)
    return _listing(entries)


def op_delete(params: dict, event) -> dict:
    label = _label(params)
    entries = _load()
    if entries.pop(label, None) is None:
        raise EngineError("not_found", "No secret with that label.")
    _save(entries)
    return _listing(entries)


def op_reveal(params: dict, event) -> dict:
    """The value, after the account password: whoever sits at an unlocked PC cannot read the box by clicking."""
    from . import accounts, auth
    label = _label(params)
    password = params.get("password")
    if not isinstance(password, str):
        raise EngineError("bad_request", "password must be a string")
    account = auth._A.account
    if not account:
        raise EngineError("forbidden", "Log in to a PC account first.")
    info = accounts.verify_login(account, password)
    password = None
    if info.pop("data_key") != at_rest.current_key():
        raise EngineError("refused", "Log in to this account again first.")
    entry = _load().get(label)
    if entry is None:
        raise EngineError("not_found", "No secret with that label.")
    return {"label": label, "value": entry.get("value")}


OPS = {"vault.list": op_list, "vault.put": op_put, "vault.delete": op_delete, "vault.reveal": op_reveal}
