# TUNABLE PARAMETERS
TICKET_MAX_S = 24 * 3600              # a ticket ends this long after it was opened, even if its process still runs
MAX_OPEN_TICKETS = 8                  # tickets open at once (one per running device process)
VALUE_BUDGET_WEI = 5 * 10**16         # ETH one ticket may send per account as transaction value (solo setup sends
                                      # 2 x 0.01 ETH to devices 1-2; deploys, deposits and requests send none)
MAX_FEE_PER_GAS_WEI = 500 * 10**9     # gas price / max fee per gas above this is refused (a stolen token must not
                                      # burn the account's ETH as fees)
MAX_GAS_LIMIT = 30_000_000            # one block's worth
MAX_BODY_BYTES = 512 * 1024           # a deploy carries contract bytecode
MAX_TX_BYTES = 256 * 1024

"""Signs transactions for the cloud key page's device processes, so their wallet session keys never leave the engine.

The cloud key page (unlinkable_api/e2e/device.mjs and the member CLI and minter it starts) spends with two session keys
of Iceberg wallets: the gas key and the request sender (payments.py, "cloud key"). Earlier the engine handed both to
the UI as hex and the UI put them in the device process's environment, from where every child (cast, forge, tor, the
member CLI, the minter daemon) inherited them. Now `pw.cloud.signer` decrypts them into this process only and opens a
*ticket*: a random 256-bit token that the device process gets instead (SIGNER_URL, SIGNER_TOKEN, GAS_ADDRESS,
RELAY_ADDRESS). The process asks this signer for each signature:

    POST http://127.0.0.1:<port>/sign   Authorization: Bearer <token>
         {"account": "gas" | "relay", "tx": "0x<unsigned transaction, as signed: the EIP-155 legacy RLP or 0x02 || RLP>"}
      -> {"r": "0x..", "s": "0x..", "y_parity": 0 | 1, "hash": "0x<signing hash>", "from": "0x.."}

What is signed is decoded and checked here, not taken on trust:
  - only EIP-155 legacy (type 0, with a chain id) and EIP-1559 (type 2) transactions: never a bare hash, a message,
    typed data or an EIP-7702 authorization, so a token cannot be turned into a signature over anything else;
  - the chain is one the app allows (policy_wallet.config.ALLOWED_CHAIN_IDS) and the ticket's chain: the one given
    when it was opened, else the first one it signed for;
  - gas price / max fee per gas at most MAX_FEE_PER_GAS_WEI, gas limit at most MAX_GAS_LIMIT;
  - the value sent per account adds up to at most VALUE_BUDGET_WEI over the ticket's life.

A ticket ends when the UI closes it (its process exited), after TICKET_MAX_S, and when the engine exits; the keys are
zeroed then. Bound to 127.0.0.1 on a random port. A request must name this exact host (DNS rebinding) and carry no
Origin header (a browser page cannot call it), and the token is compared in constant time.

Limits: a process of the same user that reads the device process's environment while the ticket is open can ask for
signatures within the checks above, until the ticket ends. It can no longer copy the key itself, and the token is
useless once the process exits."""

import atexit
import hmac
import http.server
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

ACCOUNTS = ("gas", "relay")
_TOKEN = re.compile(r"Bearer ([A-Za-z0-9_-]{43})")


class Refused(ValueError):
    """The signer will not sign this; the message says why (it reaches the device process's log)."""


@dataclass
class _Ticket:
    token: str
    keys: dict                         # account -> bytearray (zeroed on close)
    addresses: dict                    # account -> checksummed address
    chain_id: int | None
    created: float = field(default_factory=time.monotonic)
    sent_wei: dict = field(default_factory=dict)   # account -> value signed so far
    signed: int = 0

    def wipe(self) -> None:
        for k in self.keys.values():
            for i in range(len(k)):
                k[i] = 0
        self.keys.clear()


class Signer:
    def __init__(self):
        self._tickets: dict[str, _Ticket] = {}
        self._lock = threading.Lock()
        self._server: http.server.ThreadingHTTPServer | None = None

    # ---- engine side ----
    @property
    def url(self) -> str:
        self._start()
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def _start(self) -> None:
        if self._server is not None:
            return
        signer = self

        class Handler(_Handler):
            owner = signer

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, name="cloud-signer", daemon=True).start()

    def _expire(self) -> None:
        now = time.monotonic()
        for t in [t for t, k in self._tickets.items() if now - k.created > TICKET_MAX_S]:
            self._tickets.pop(t).wipe()

    def open(self, keys: dict, chain_id: int | None = None) -> dict:
        """keys: account ("gas" / "relay") -> 32-byte private key. Returns {url, token, addresses, expires_in}."""
        from eth_keys import keys as ek
        from policy_wallet import config
        if not keys or set(keys) - set(ACCOUNTS):
            raise ValueError("keys must name gas and/or relay")
        if chain_id is not None and chain_id not in config.ALLOWED_CHAIN_IDS:
            raise Refused(f"chain {chain_id} is not one this app uses")
        held = {a: bytearray(k) for a, k in keys.items()}
        try:
            addresses = {a: ek.PrivateKey(bytes(k)).public_key.to_checksum_address() for a, k in held.items()}
        except Exception:
            for k in held.values():
                k[:] = bytes(len(k))
            raise ValueError("not a private key") from None
        ticket = _Ticket(secrets.token_urlsafe(32), held, addresses, chain_id)
        with self._lock:
            self._expire()
            if len(self._tickets) >= MAX_OPEN_TICKETS:
                ticket.wipe()
                raise Refused("Too many cloud key processes are signing at once. Stop one first.")
            self._tickets[ticket.token] = ticket
        return {"url": self.url, "token": ticket.token, "addresses": dict(addresses), "expires_in": TICKET_MAX_S}

    def close(self, token: str) -> dict | None:
        """Ends a ticket. Returns what it signed ({signed, sent_wei}), or None when it was not open."""
        with self._lock:
            ticket = self._tickets.pop(token, None) if isinstance(token, str) else None
        if ticket is None:
            return None
        ticket.wipe()
        return {"signed": ticket.signed, "sent_wei": {a: str(v) for a, v in ticket.sent_wei.items()}}

    def close_all(self) -> None:
        with self._lock:
            tickets, self._tickets = list(self._tickets.values()), {}
        for t in tickets:
            t.wipe()

    def open_count(self) -> int:
        with self._lock:
            self._expire()
            return len(self._tickets)

    def sign(self, token: str, account: str, unsigned: bytes) -> dict:
        from eth_keys import keys as ek
        from eth_utils import keccak
        with self._lock:
            self._expire()
            ticket = self._ticket(token)
            if ticket is None:
                raise PermissionError("unknown or ended ticket")
            tx = decode(unsigned)
            if account not in ticket.keys:
                raise Refused(f"this ticket has no {account} key")
            _check(ticket, account, tx)
            key = ek.PrivateKey(bytes(ticket.keys[account]))
            if tx["chain_id"] is not None and ticket.chain_id is None:
                ticket.chain_id = tx["chain_id"]
            ticket.sent_wei[account] = ticket.sent_wei.get(account, 0) + tx["value"]
            ticket.signed += 1
            address = ticket.addresses[account]
        digest = keccak(unsigned)
        sig = key.sign_msg_hash(digest)
        del key
        return {"r": f"0x{sig.r:064x}", "s": f"0x{sig.s:064x}", "y_parity": sig.v, "hash": "0x" + digest.hex(), "from": address}

    def _ticket(self, token: str) -> _Ticket | None:
        """The ticket for `token`, compared in constant time against every open one."""
        found = None
        for t, ticket in self._tickets.items():
            if hmac.compare_digest(t.encode(), token.encode()):
                found = ticket
        return found


def _check(ticket: _Ticket, account: str, tx: dict) -> None:
    from policy_wallet import config
    chain = tx["chain_id"]
    if chain not in config.ALLOWED_CHAIN_IDS:
        raise Refused(f"chain {chain} is not one this app uses")
    if ticket.chain_id is not None and chain != ticket.chain_id:
        raise Refused(f"this ticket signs for chain {ticket.chain_id}, not {chain}")
    if tx["fee_per_gas"] > MAX_FEE_PER_GAS_WEI:
        raise Refused(f"gas price above {MAX_FEE_PER_GAS_WEI // 10**9} gwei")
    if tx["gas"] > MAX_GAS_LIMIT:
        raise Refused(f"gas limit above {MAX_GAS_LIMIT}")
    if ticket.sent_wei.get(account, 0) + tx["value"] > VALUE_BUDGET_WEI:
        raise Refused(f"the {account} key may send at most {VALUE_BUDGET_WEI / 10**18:g} ETH per process")


def _uint(b: bytes, name: str) -> int:
    if not isinstance(b, bytes) or len(b) > 32 or (b and b[0] == 0):
        raise Refused(f"bad {name}")
    return int.from_bytes(b, "big")


def decode(unsigned: bytes) -> dict:
    """The fields that are checked, from a transaction in the form it is signed in. Refuses anything else."""
    import rlp
    if not isinstance(unsigned, bytes) or not unsigned:
        raise Refused("empty transaction")
    if len(unsigned) > MAX_TX_BYTES:
        raise Refused("transaction too large")
    typed = unsigned[0] < 0xc0
    if typed and unsigned[0] != 2:
        raise Refused("only legacy (EIP-155) and EIP-1559 transactions are signed")
    try:
        items = rlp.decode(unsigned[1:] if typed else unsigned, strict=True)
    except Exception:
        raise Refused("not an RLP transaction") from None
    if not isinstance(items, list) or len(items) != 9:
        raise Refused("unexpected transaction fields" + ("" if typed else " (a legacy transaction needs EIP-155)"))
    if typed:
        chain, nonce, _tip, fee, gas, to, value, data, access = items
        if not isinstance(access, list):
            raise Refused("bad access list")
    else:
        nonce, fee, gas, to, value, data, chain, zero1, zero2 = items
        if zero1 != b"" or zero2 != b"":
            raise Refused("a legacy transaction needs EIP-155 (chain id, 0, 0)")
    if not isinstance(to, bytes) or len(to) not in (0, 20) or not isinstance(data, bytes):
        raise Refused("bad destination or data")
    out = {"type": 2 if typed else 0, "chain_id": _uint(chain, "chain id"), "nonce": _uint(nonce, "nonce"),
           "fee_per_gas": _uint(fee, "fee"), "gas": _uint(gas, "gas"), "to": ("0x" + to.hex()) if to else None,
           "value": _uint(value, "value"), "data_len": len(data)}
    if typed:
        _uint(_tip, "priority fee")
    if out["chain_id"] == 0:
        raise Refused("a transaction without a chain id is not signed")
    return out


class _Handler(http.server.BaseHTTPRequestHandler):
    owner: Signer
    server_version = "iceberg"
    sys_version = ""

    def log_message(self, *_):   # the engine's stderr is the UI's log; keep it quiet
        pass

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        for k, v in {"Content-Type": "application/json", "Content-Length": str(len(data)),
                     "Cache-Control": "no-store"}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(405, {"error": "POST /sign only"})

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 < n <= MAX_BODY_BYTES:
            self.close_connection = True
            return self._send(413, {"error": "too large"})
        # Read the body before any answer: replying while the client still sends makes Windows abort the connection.
        raw_body = self.rfile.read(n)
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_address[1]}":
            return self._send(421, {"error": "wrong host"})
        if self.headers.get("Origin") is not None:      # a browser page; device processes send none
            return self._send(403, {"error": "forbidden"})
        if self.path != "/sign":
            return self._send(404, {"error": "not found"})
        m = _TOKEN.fullmatch(self.headers.get("Authorization") or "")
        if m is None:
            return self._send(401, {"error": "no ticket"})
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            return self._send(415, {"error": "json only"})
        try:
            body = json.loads(raw_body)
            account, raw = body["account"], body["tx"]
            if not isinstance(account, str) or not isinstance(raw, str) or not re.fullmatch(r"0x([0-9a-fA-F]{2})+", raw):
                raise ValueError
            unsigned = bytes.fromhex(raw[2:])
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"error": "expected {account, tx: 0x-hex}"})
        try:
            return self._send(200, self.owner.sign(m[1], account, unsigned))
        except PermissionError as e:
            return self._send(401, {"error": str(e)})
        except Refused as e:
            return self._send(403, {"error": str(e)})


SIGNER = Signer()
atexit.register(SIGNER.close_all)
