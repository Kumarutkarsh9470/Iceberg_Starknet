"""Checks IcebergAccount against a real Starknet sequencer (starknet-devnet runs blockifier), for the protocol
behaviour that snforge unit tests cannot show:

  1. deployment through the Universal Deployer from an owner account
  2. a session-key transfer, signed [public_key, r, s] with starknet-py, is accepted and moves tokens
  3. validation refuses (the transaction is never included): a recipient not on the allowlist, an amount over the
     per-payment limit, a fee bound over the per-transaction fee cap
  4. a transaction that passes validation and reverts in __execute__ (over the daily limit): the fee counter written
     in __validate__ keeps the whole fee bound, so reverting transactions cannot drain the account through fees
  5. the fee actually charged is at most the bound the account counted

Run (devnet on 127.0.0.1:5050 with at least 2 predeployed accounts, contracts built with `scarb build`):

    starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET
    python scripts/devnet_check.py target/dev

Uses only devnet's predeployed test accounts (their keys are public test keys). Exit status 0 when every check passes.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import urllib.request
from pathlib import Path

from starknet_py.contract import Contract
from starknet_py.hash.selector import get_selector_from_name
from starknet_py.net.account.account import Account
from starknet_py.net.client_errors import ClientError
from starknet_py.net.client_models import Call, ResourceBounds, ResourceBoundsMapping
from starknet_py.net.full_node_client import FullNodeClient
from starknet_py.net.signer.base_signer import BaseSigner
from starknet_py.net.signer.key_pair import KeyPair
from starknet_py.net.signer.stark_curve_signer import StarkCurveSigner

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from starknet_wallet.deploy import compiled_class_hash  # noqa: E402 - after the path to source/src

STRK = 0x04718F5A0FC34CC1AF16A1CDEE98FFB20C31F5CD61D6AB07201858F4287C938D   # STRK fee token, same address on devnet
DAY = 86400
RESOURCES = ("l1_gas", "l1_data_gas", "l2_gas")


class SessionSigner(BaseSigner):
    """Signs this account's transactions with the session key. IcebergAccount expects [public_key, r, s]."""

    def __init__(self, account_address: int, key_pair: KeyPair, chain_id: int):
        self._inner = StarkCurveSigner(account_address, key_pair, chain_id)
        self._public = key_pair.public_key

    @property
    def public_key(self) -> int:
        return self._public

    def sign_transaction(self, transaction):
        return [self._public, *self._inner.sign_transaction(transaction)]

    def sign_message(self, typed_data, account_address):
        raise NotImplementedError("session keys do not sign messages")


def bound_of(rb, tip: int = 0) -> int:
    """The fee bound the account counts (IcebergAccount::max_fee): sum of max_amount * max_price, plus tip * L2 max."""
    return sum(getattr(rb, r).max_amount * getattr(rb, r).max_price_per_unit for r in RESOURCES) + tip * rb.l2_gas.max_amount


def devnet_call(rpc: str, method: str, params: dict):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(rpc, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:   # noqa: S310 (a local devnet URL given on the command line)
        return json.loads(r.read())["result"]


async def run(rpc: str, art: Path) -> list[tuple[str, bool, str]]:
    client = FullNodeClient(node_url=rpc)
    chain = int(await client.get_chain_id(), 16)
    predeployed = devnet_call(rpc, "devnet_getPredeployedAccounts", {})
    owner_info, bob_info = predeployed[0], predeployed[1]
    owner = Account(address=owner_info["address"], client=client, chain=chain,
                    key_pair=KeyPair.from_private_key(int(owner_info["private_key"], 16)))
    bob = int(bob_info["address"], 16)
    eve = 0xE7E      # never on the allowlist
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail="") -> None:
        checks.append((name, bool(ok), str(detail)))

    def artifact(name: str, kind: str) -> str:
        return (art / f"iceberg_account_{name}.{kind}.json").read_text()

    async def declare_and_deploy(name: str, args):
        version = (await owner.client.get_block()).starknet_version
        declared = await Contract.declare_v3(owner, compiled_contract=artifact(name, "contract_class"),
                                             compiled_class_hash=compiled_class_hash(
                                                 artifact(name, "compiled_contract_class"), version),
                                             auto_estimate=True)
        await declared.wait_for_acceptance()
        deployed = await declared.deploy_v3(constructor_args=args, auto_estimate=True)
        return (await deployed.wait_for_acceptance()).deployed_contract

    token = await declare_and_deploy("MockERC20", {"name": "Mock", "symbol": "MCK"})
    session = KeyPair.generate()
    now = (await client.get_block("latest")).timestamp
    iceberg = await declare_and_deploy("IcebergAccount", {
        "owner": int(owner_info["address"], 16), "guardian": 0,
        "session_key": session.public_key, "session_expiry": now + 30 * DAY,
        "recipients": [bob],
        "tokens": [{"token": token.address, "per_tx": 100, "daily": 250}],
        "fee_per_tx": 10 ** 17, "fee_daily": 10 ** 18,
    })
    check("1 deployed through the Universal Deployer", iceberg.address != 0, hex(iceberg.address))

    await (await token.functions["mint"].invoke_v3(iceberg.address, 10_000, auto_estimate=True)).wait_for_acceptance()
    fund = Call(STRK, get_selector_from_name("transfer"), [iceberg.address, 20 * 10 ** 18, 0])
    await client.wait_for_tx((await owner.execute_v3(fund, auto_estimate=True)).transaction_hash)

    agent = Account(address=iceberg.address, client=client, chain=chain,
                    signer=SessionSigner(iceberg.address, session, chain))

    async def view(name: str, *args) -> int:
        return (await iceberg.functions[name].call(*args))[0]

    async def balance(who: int) -> int:
        return (await token.functions["balance_of"].call(who))[0]

    def transfer(to: int, amount: int) -> Call:
        return Call(token.address, get_selector_from_name("transfer"), [to, amount, 0])

    # 2 + 5: an allowed transfer
    sent = await agent.execute_v3(transfer(bob, 60), auto_estimate=True)
    await client.wait_for_tx(sent.transaction_hash)
    receipt = await client.get_transaction_receipt(sent.transaction_hash)
    tx = await client.get_transaction(sent.transaction_hash)
    bound = bound_of(tx.resource_bounds, tx.tip)
    check("2 session transfer executed", receipt.execution_status.name == "SUCCEEDED" and await balance(bob) == 60,
          receipt.execution_status)
    check("5 actual fee <= counted bound", receipt.actual_fee.amount <= bound, f"{receipt.actual_fee.amount} <= {bound}")
    check("5 fee counter equals the bound", await view("get_fee_spent_today") == bound, bound)

    # 3: refused in __validate__ (estimation or the node's validation fails, nothing is included)
    over_cap = ResourceBoundsMapping(l1_gas=ResourceBounds(0, 2 * 10 ** 9), l1_data_gas=ResourceBounds(2000, 2 * 10 ** 9),
                                     l2_gas=ResourceBounds(20_000_000, 6 * 10 ** 9))   # bound 1.2e17 > cap 1e17
    for name, call, bounds, reason in (("3 recipient not on the allowlist", transfer(eve, 10), None, "recipient not allowed"),
                                       ("3 amount over the per-payment limit", transfer(bob, 101), None, "per-tx limit"),
                                       ("3 fee bound over the fee cap", transfer(bob, 1), over_cap, "fee per-tx cap")):
        nonce = await agent.get_nonce()
        try:
            if bounds is None:
                await agent.execute_v3(call, auto_estimate=True)
            else:
                await agent.execute_v3(call, resource_bounds=bounds)
            check(name, False, "accepted")
        except ClientError as e:
            check(name, reason in str(e) and await agent.get_nonce() == nonce, reason if reason in str(e) else str(e)[:300])

    # 4: passes validation, reverts in __execute__ (60 + 100 + 100 > daily 250)
    await client.wait_for_tx((await agent.execute_v3(transfer(bob, 100), auto_estimate=True)).transaction_hash)
    before = await view("get_fee_spent_today")
    estimate = await agent.estimate_fee(await agent.sign_invoke_v3(transfer(bob, 1), auto_estimate=True))
    bounds = estimate.to_resource_bounds(amount_multiplier=2, unit_price_multiplier=2)
    sent = await agent.execute_v3(transfer(bob, 100), resource_bounds=bounds)
    try:
        await client.wait_for_tx(sent.transaction_hash)
    except Exception:          # starknet-py raises on a REVERTED receipt; the receipt is read below
        pass
    receipt = await client.get_transaction_receipt(sent.transaction_hash)
    after = await view("get_fee_spent_today")
    check("4 over the daily limit reverts in __execute__",
          receipt.execution_status.name == "REVERTED" and "daily limit" in (receipt.revert_reason or ""), receipt.execution_status)
    check("4 the reverted transaction paid a fee", receipt.actual_fee.amount > 0, receipt.actual_fee.amount)
    check("4 fee counter kept the whole bound after the revert", after - before == bound_of(bounds), f"{before} -> {after}")
    check("4 no tokens moved by the reverted transfer", await balance(bob) == 160, await balance(bob))
    return checks


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("artifacts", type=Path, help="scarb build output folder (target/dev)")
    ap.add_argument("--rpc", default="http://127.0.0.1:5050/rpc")
    a = ap.parse_args()
    checks = asyncio.run(run(a.rpc, a.artifacts))
    for name, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}  ({detail})")
    failed = [c for c in checks if not c[1]]
    print(f"{len(checks) - len(failed)}/{len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
