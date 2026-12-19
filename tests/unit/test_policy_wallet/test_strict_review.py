"""P0-6 (safe subset): with a local RPC Handler in the strict profile, every broadcast first asks the handler to review
exactly that transaction (crawler_prepareOperation) and requires the review to name the same signing hash. Any
failure there means nothing was broadcast. A handler that does not review is asked once."""
import pytest
from eth_account import Account
from eth_account.typed_transactions import TypedTransaction

from policy_wallet import rpc as rpc_mod
from policy_wallet.rpc import Rpc, RpcError, strict_draft

LOCAL = "http://127.0.0.1:8000/rpc"
KEY = Account.create()
TX = {"type": 2, "chainId": 11155111, "nonce": 7, "to": "0x" + "11" * 20, "value": 0, "gas": 90_000,
      "maxFeePerGas": 3 * 10 ** 9, "maxPriorityFeePerGas": 10 ** 9, "data": "0xb61d27f6" + "00" * 32,
      "accessList": [{"address": "0x" + "22" * 20, "storageKeys": ["0x" + "00" * 31 + "05"]}]}
RAW = "0x" + bytes(Account.sign_transaction(TX, KEY.key).raw_transaction).hex()
SIGNING_HASH = "0x" + TypedTransaction.from_dict(TX).hash().hex().removeprefix("0x")


@pytest.fixture(autouse=True)
def _fresh_memory(monkeypatch):
    monkeypatch.setattr(rpc_mod, "_NOT_STRICT", set())


class Handler:
    """Answers like the RPC Handler: `review` is the reply to crawler_prepareOperation (a dict, or an error tuple)."""

    def __init__(self, review=None, readiness=None):
        self.review, self.readiness, self.calls = review, readiness, []

    def __call__(self, rpc, msg):
        self.calls.append((msg["method"], msg["params"]))
        answer = {"crawler_prepareOperation": self.review, "crawler_operationReadiness": self.readiness,
                  "eth_sendRawTransaction": "0x" + "ab" * 32}[msg["method"]]
        if isinstance(answer, tuple):
            code, text = answer
            if code == "transport":
                raise RpcError(text, transport=True)
            return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": code, "message": text}}
        return {"jsonrpc": "2.0", "id": msg["id"], "result": answer}


def _rpc(monkeypatch, handler, url=LOCAL):
    monkeypatch.setattr(Rpc, "_post", lambda self, msg: handler(self, msg))
    return Rpc(url)


def test_the_review_names_this_transaction_then_it_is_sent(monkeypatch):
    h = Handler(review={"signingHash": SIGNING_HASH, "operation": "transfer", "blockHash": "0x" + "cd" * 32})
    assert _rpc(monkeypatch, h).send_raw(RAW) == "0x" + "ab" * 32
    assert [m for m, _ in h.calls] == ["crawler_prepareOperation", "eth_sendRawTransaction"]
    sender, draft = h.calls[0][1]
    assert sender == KEY.address
    assert draft == strict_draft(TX)
    assert set(draft) == {"chainId", "nonce", "gas", "maxFeePerGas", "maxPriorityFeePerGas", "to", "value", "accessList", "input"}
    assert draft["accessList"] == [{"address": "0x" + "22" * 20, "storageKeys": ["0x" + "00" * 31 + "05"]}]


@pytest.mark.parametrize("review, words", [
    ({"signingHash": "0x" + "00" * 32}, "reviewed a different transaction"),
    ((-32000, "would_fail: execution_reverted"), "would_fail"),
    ((-32000, "stale: no_fresh_verified_state"), "stale"),
    (("transport", "timed out"), "could not be reached"),
])
def test_a_failed_review_sends_nothing_and_says_so(monkeypatch, review, words):
    h = Handler(review=review)
    with pytest.raises(RpcError) as e:
        _rpc(monkeypatch, h).send_raw(RAW)
    assert words in str(e.value)
    assert e.value.unreached and not e.value.transport         # certainly not broadcast
    assert "eth_sendRawTransaction" not in [m for m, _ in h.calls]


def test_a_handler_that_does_not_review_is_asked_once(monkeypatch):
    h = Handler(review=(-32601, "Strict transfer review is disabled"))
    rpc = _rpc(monkeypatch, h)
    rpc.send_raw(RAW)
    rpc.send_raw(RAW)
    assert [m for m, _ in h.calls] == ["crawler_prepareOperation", "eth_sendRawTransaction", "eth_sendRawTransaction"]
    assert rpc.strict_readiness(KEY.address, strict_draft(TX)) is None and len(h.calls) == 3


def test_a_remote_provider_is_never_asked_for_a_review(monkeypatch):
    h = Handler(review={"signingHash": SIGNING_HASH})
    _rpc(monkeypatch, h, url="https://rpc.example.org/key").send_raw(RAW)
    assert [m for m, _ in h.calls] == ["eth_sendRawTransaction"]


def test_readiness_is_shown_never_raised(monkeypatch):
    rpc = _rpc(monkeypatch, Handler(readiness={"state": "would_fail", "reason": "execution_reverted"}))
    assert rpc.strict_readiness(KEY.address, strict_draft(TX))["state"] == "would_fail"
    rpc = _rpc(monkeypatch, Handler(readiness=(-32000, "Transfer preparation is busy")))
    assert rpc.strict_readiness(KEY.address, strict_draft(TX)) is None


def test_the_preview_line_names_the_state(monkeypatch):
    from policy_wallet.signer import SessionSigner
    signer = SessionSigner.__new__(SessionSigner)
    signer.address = KEY.address
    signer.rpc = _rpc(monkeypatch, Handler(readiness={"state": "ready"}))
    assert "ready against verified state" in signer._strict_readiness(TX)
    signer.rpc = _rpc(monkeypatch, Handler(readiness={"state": "missing_coverage", "reason": "peer_data_unavailable"}))
    line = signer._strict_readiness(TX)
    assert "not ready (missing_coverage: peer_data_unavailable)" in line and "approval is refused" in line
    signer.rpc = _rpc(monkeypatch, Handler(readiness=(-32601, "Strict operation review is disabled")))
    assert signer._strict_readiness(TX) is None


def test_a_contract_creation_is_left_to_the_handler(monkeypatch):
    deploy = {**TX, "to": None, "data": "0x6080"}
    deploy.pop("to")
    raw = "0x" + bytes(Account.sign_transaction(deploy, KEY.key).raw_transaction).hex()
    h = Handler(review={"signingHash": SIGNING_HASH})
    _rpc(monkeypatch, h).send_raw(raw)
    assert [m for m, _ in h.calls] == ["eth_sendRawTransaction"]
