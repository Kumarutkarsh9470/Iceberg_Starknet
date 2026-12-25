# TUNABLE PARAMETERS
BUILD_MAX_PRE_SEVERITY = 1        # the build runs only while no earlier check ended in CLARIFY (2) or REJECT (3)

"""Transaction build and independent decode (B1-B3). `built` runs the build once per request; B1, B2 and B3 each report their part.
build, erc20_calldata and decode_calldata are moved unchanged from evaluate.py so the bytes are identical to v2."""
import re

from access_layer.helpers import sha, short
from access_layer.check_core import R, SEV
from access_layer.helpers import _to_base
from core import chain


def erc20_calldata(to, units):
    return "0xa9059cbb" + to.lower()[2:].rjust(64, "0") + hex(units)[2:].rjust(64, "0")


def starknet_transfer_calldata(to, units):
    """A Starknet ERC-20 transfer as one hex string: the `transfer` selector, then the call's calldata (recipient,
    amount low 128 bits, amount high 128 bits), each as 64 hex digits: the call starknet_wallet.calls.transfer builds."""
    from starknet_wallet import calls
    low, high = calls.split_u256(units)
    return "0x" + "".join(f"{x:064x}" for x in (calls.TRANSFER, int(to, 16), low, high))


def decode_starknet_transfer(data):
    """(recipient as 0x + 64 digits, amount) from starknet_transfer_calldata's form, or None."""
    from starknet_wallet import calls
    if not (isinstance(data, str) and re.fullmatch(r"0x[0-9a-f]{256}", data)):
        return None
    selector, to, low, high = (int(data[2 + 64 * k:66 + 64 * k], 16) for k in range(4))
    if selector != calls.TRANSFER or low >= calls.U128 or high >= calls.U128:
        return None
    return f"0x{to:064x}", low + high * calls.U128


def transfer_calldata(to, units):
    """A token transfer's data on the active chain, as build() writes it."""
    return starknet_transfer_calldata(to, units) if chain.active().is_starknet else erc20_calldata(to, units)


def decode_calldata(data):
    if not (isinstance(data, str) and data.startswith("0xa9059cbb") and len(data) == 138):
        return None
    if data[10:34] != "0" * 24:
        return None
    return "0x" + data[34:74], int(data[74:], 16)


def build(c, flag_codes, request_id):
    txs, res = [], {}
    sender, nonce = c.s["wallet"]["account"], c.s["wallet"]["nonce"]
    b2 = []
    starknet = chain.active().is_starknet
    for i, t in enumerate(c.ts):
        reg = c.reg[t["asset"]["symbol"]]
        units = _to_base(t["amount"], t["asset"]["symbol"].lower(), reg)
        if starknet:
            # The reviewed transfer as the Starknet signer builds it: the native asset by recipient and amount (the
            # signer pays it through the token's `transfer`), a token as its `transfer` call on the registry contract.
            # Fees are bounded by the signer and by the account contract's fee caps, not here.
            kind = "starknet-transfer" if reg["native"] else "starknet-invoke"
            if reg["native"]:
                tx = {"type": kind, "chainId": c.chain, "nonce": nonce + i, "from": sender, "to": t["recipient_address"], "value": units, "data": "0x"}
                dec = (tx["to"].lower(), tx["value"]) if tx["data"] == "0x" else None
            else:
                try:
                    data = starknet_transfer_calldata(t["recipient_address"], units)
                except (ValueError, TypeError):
                    data = None
                tx = {"type": kind, "chainId": c.chain, "nonce": nonce + i, "from": sender, "to": reg["contract"], "value": 0, "data": data}
                dec = decode_starknet_transfer(tx["data"]) if tx["value"] == 0 else None
        elif reg["native"]:
            tx = {"type": 2, "chainId": c.chain, "nonce": nonce + i, "from": sender, "to": t["recipient_address"], "value": units, "data": "0x",
                  "gas": 21000, "maxFeePerGas": "capped from fee history", "accessList": [], "authorizationList": None}
            dec = (tx["to"].lower(), tx["value"]) if tx["data"] == "0x" else None
        else:
            tx = {"type": 2, "chainId": c.chain, "nonce": nonce + i, "from": sender, "to": reg["contract"], "value": 0,
                  "data": erc20_calldata(t["recipient_address"], units), "gas": 65000, "maxFeePerGas": "capped from fee history", "accessList": [], "authorizationList": None}
            dec = decode_calldata(tx["data"]) if tx["value"] == 0 else None
        if dec is None or dec[0] != t["recipient_address"].lower() or dec[1] != units or tx["chainId"] != c.chain or tx["type"] != (kind if starknet else 2):
            b2.append(R("REJECT", f"transfers[{i}]: decoded bytes do not equal the validated intent", "SCHEMA_VIOLATION"))
        if t["asset"]["chain_id"] != c.chain or str(reg["contract"]).lower() != str(t["asset"]["contract"]).lower():
            b2.append(R("REJECT", f"transfers[{i}]: the builder used the registry's {t['asset']['symbol']} on chain {c.chain}; the plan named "
                                  f"{short(t['asset']['contract'])} on chain {t['asset']['chain_id']}. Bytes and plan disagree", "ASSET_MISMATCH"))
        txs.append({"tx": tx, "decoded": {"recipient": dec[0] if dec else None, "base_units": dec[1] if dec else None, "asset": t["asset"]["symbol"],
                                          "amount": t["amount"], "payee": t["payee"]}})
    if starknet:
        res["B1"] = R("PASS", f"{len(txs)} Starknet transfer(s); native {chain.active().native_symbol}: recipient and amount; token: value 0, "
                              "transfer(recipient, amount) on the registry's contract")
    else:
        res["B1"] = R("PASS", f"{len(txs)} type-2 transaction(s); native: empty data; ERC-20: value 0, 68-byte transfer; no access or authorisation list")
    res["B2"] = b2[0] if b2 else R("PASS", "independent decoder returns the same recipient, amount and chain")
    # expires_at: set by the API from its own clock; the approval is bound to the review window
    digest = sha({"request": request_id, "snapshot": c.env["snapshot"], "chain": c.chain, "sender": sender, "txs": [x["tx"] for x in txs], "flags": sorted(flag_codes),
                  "conditions": [t.get("condition") for t in c.p["transfers"]], "expires_at": c.env.get("expires_at")})
    res["B3"] = R("PASS", f"digest {digest} over request, snapshot, chain, sender, nonce, to, value, data and {len(flag_codes)} flag(s)")
    return txs, digest, res


def built(c, results):
    """Returns {"res": {B1, B2, B3 results}, "txs": ..., "digest": ...}; cached on the context so the three nodes share one build."""
    if getattr(c, "dag_build", None) is not None:
        return c.dag_build
    pre = max((SEV[r["status"]] for r in results.values()), default=0)
    if pre <= BUILD_MAX_PRE_SEVERITY and c.ts and all(t["asset"]["symbol"] in c.reg for t in c.ts):
        flag_codes = [r["code"] for r in results.values() if r["status"] in ("FLAG", "BLOCK") and r.get("code")]
        txs, digest, bres = build(c, flag_codes, c.env.get("request_id"))
        if bres["B2"]["status"] == "REJECT":
            txs = digest = None
        out = {"res": bres, "txs": txs, "digest": digest}
    else:
        msg = "not built: request did not pass" if c.ts else "no transfer"
        out = {"res": {k: R("NA", msg) for k in ("B1", "B2", "B3")}, "txs": None, "digest": None}
    c.dag_build = out
    return out
