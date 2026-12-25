"""Strict JSON parsing and the refusal envelope."""
from access_layer.stage0_to_3_ingress.strictjson import loads as strict_loads

__all__ = ["refused", "strict_loads"]


def refused(code: str, message: str) -> dict:
    return {"verdict": "REJECT", "code": code, "reply": message, "review": None}
