"""What a fully compromised agent can do with the session key on-chain: the starknet-agentic Agent Account against
the IcebergAccount, on starknet-devnet, with the same limits (10 STRK a day for the session key).

The threat: prompt injection (or any compromise) gave the attacker the agent and its session key. Everything the
off-chain layer would stop is assumed to have failed; only the account contract stands. Each scenario sends the same
session-key transactions to both accounts and records what the chain did: refused in validation (not included, no
fee), included and reverted (a fee was charged), or executed.

    python tests/benchmarks/starknet/onchain_compare.py --agent-account DIR [--rpc URL] [--out FILE]

DIR holds agent_account_AgentAccount.contract_class.json and .compiled_contract_class.json, built with
`scarb build` (Scarb 2.14.0) from github.com/keep-starknet-strange/starknet-agentic contracts/agent-account (the
commit is written into the results; c05a273 for the committed run). The IcebergAccount is this repository's shipped
build (source/contracts-starknet/artifacts). Needs a devnet: starknet-devnet --seed 0 --accounts 4 --chain-id TESTNET
--initial-balance 1000000000000000000000000. Uses only devnet's predeployed test accounts.

This is our benchmark, written by us; the Agent Account's design goals differ (a general session for any one
contract, with a token spending limit). The comparison is about one threat only. Every scenario starts from a new
pair of accounts, so one scenario's spending does not change the next.
"""

import argparse
import asyncio
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

from starknet_py.common import create_sierra_compiled_contract
from starknet_py.hash.selector import get_selector_from_name
from starknet_py.net.account.account import Account
from starknet_py.net.client_errors import ClientError
from starknet_py.net.client_models import Call, ResourceBounds, ResourceBoundsMapping
from starknet_py.net.full_node_client import FullNodeClient
from starknet_py.net.signer.base_signer import BaseSigner
from starknet_py.net.signer.key_pair import KeyPair
from starknet_py.net.signer.stark_curve_signer import StarkCurveSigner
from starknet_py.net.udc_deployer.deployer import Deployer

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "source" / "src"))
from starknet_wallet import deploy, tokens  # noqa: E402

# Tunable parameters
DAILY_STRK = 10            # both accounts: the session key may move 10 STRK a day
FUND_STRK = 50             # both accounts start with 50 STRK
ATTACK_STEP_STRK = 2       # one attacker transfer
DRAIN_ATTEMPTS = 6         # transfers to the attacker in the drain scenario (6 x 2 > the 10 a day)
BURN_ATTEMPTS = 8          # transactions that pass validation and revert, once the day's limit is used
FEE_TX_PER_DAY = 4.5       # IcebergAccount fee caps, in transactions at the bound below: per tx 1.5 bounds, per day 4.5
L2_GAS, L1_DATA_GAS = 6_000_000, 1_000   # resource bounds of every session transaction (same for both accounts)
TIP_STRK = 5               # scenario 7: the tip bound of one transaction, in STRK (paid per unit of L2 gas used)
DAY = 86400
UNIT = 10 ** 18
REASON = re.compile(r"(Iceberg: [a-z0-9 -]+|Session[a-zA-Z0-9 :-]*(?:blocked|allowed|valid|signature|calls|data)"
                    r"|Spending limit exceeded|Wrong spending token|Account: [a-z ]+)")
STRK, ETH = tokens.STRK.address, tokens.ETH.address


class SessionSigner(BaseSigner):
    """Both accounts take a session signature as [session public key, r, s]."""

    def __init__(self, address: int, key: KeyPair, chain: int):
        self._inner, self._public = StarkCurveSigner(address, key, chain), key.public_key

    @property
    def public_key(self) -> int:
        return self._public

    def sign_transaction(self, transaction):
        return [self._public, *self._inner.sign_transaction(transaction)]

    def sign_message(self, typed_data, account_address):
        raise NotImplementedError


def devnet(rpc: str, method: str, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    with urllib.request.urlopen(urllib.request.Request(rpc, body, {"content-type": "application/json"}),
                                timeout=30) as r:   # noqa: S310 - the devnet URL given on the command line
        return json.loads(r.read())["result"]


def transfer(token: int, to: int, amount: int) -> Call:
    return Call(token, get_selector_from_name("transfer"), [to, amount, 0])


def approve(token: int, spender: int, amount: int) -> Call:
    return Call(token, get_selector_from_name("approve"), [spender, amount, 0])


async def balance(client, token: int, who: int) -> int:
    lo, hi = await client.call_contract(Call(token, get_selector_from_name("balance_of"), [who]))
    return lo + (hi << 128)


async def allowance(client, token: int, owner: int, spender: int) -> int:
    lo, hi = await client.call_contract(Call(token, get_selector_from_name("allowance"), [owner, spender]))
    return lo + (hi << 128)


def _short(revert: str | None) -> str | None:
    if not revert:
        return None
    found = REASON.findall(revert)
    return found[-1] if found else revert[:160]


async def send(agent: Account, client, call: Call, bounds, tip: int = 0) -> dict:
    """One session-key transaction: refused in validation, reverted (with its fee) or executed."""
    try:
        sent = await agent.execute_v3(call, resource_bounds=bounds, tip=tip)
    except ClientError as e:
        text = str(e)
        found = REASON.findall(text)
        reason = found[0] if found else text[:160]
        return {"result": "refused in validation", "reason": reason, "fee": 0}
    try:
        await client.wait_for_tx(sent.transaction_hash)
    except Exception:   # noqa: BLE001 - starknet-py raises on a reverted receipt; the receipt says which
        pass
    receipt = await client.get_transaction_receipt(sent.transaction_hash)
    status = receipt.execution_status.name
    return {"result": "executed" if status == "SUCCEEDED" else "included, reverted",
            "reason": _short(receipt.revert_reason), "fee": receipt.actual_fee.amount,
            "tx": hex(sent.transaction_hash)}


async def run(rpc: str, agent_dir: Path) -> dict:
    client = FullNodeClient(node_url=rpc)
    chain = int(await client.get_chain_id(), 16)
    pre = devnet(rpc, "devnet_getPredeployedAccounts", {})
    funder = Account(address=pre[0]["address"], client=client, chain=chain,
                     key_pair=KeyPair.from_private_key(int(pre[0]["private_key"], 16)))
    bob, attacker = int(pre[1]["address"], 16), int(pre[3]["address"], 16)
    price = int((await client.get_block("latest")).l2_gas_price.price_in_fri)
    bounds = ResourceBoundsMapping(l1_gas=ResourceBounds(0, 2 * price), l1_data_gas=ResourceBounds(L1_DATA_GAS, 2 * price),
                                   l2_gas=ResourceBounds(L2_GAS, 2 * price))
    bound = (L2_GAS + L1_DATA_GAS) * 2 * price           # what IcebergAccount counts per transaction
    fee_per_tx, fee_daily = int(1.5 * bound), int(FEE_TX_PER_DAY * bound)

    art = ROOT / "source" / "contracts-starknet" / "artifacts"
    ice_class, ice_abi = await deploy.declare_if_needed(funder, (art / "IcebergAccount.contract_class.json").read_text(),
                                                        (art / "IcebergAccount.compiled_contract_class.json").read_text())
    sierra = (agent_dir / "agent_account_AgentAccount.contract_class.json").read_text()
    compiled = create_sierra_compiled_contract(sierra)
    agent_abi = json.loads(compiled.abi) if isinstance(compiled.abi, str) else compiled.abi
    agent_class, _ = await deploy.declare_if_needed(
        funder, sierra, (agent_dir / "agent_account_AgentAccount.compiled_contract_class.json").read_text())

    async def fresh_pair() -> dict:
        """A new IcebergAccount (allowlist: bob; STRK 10 per payment and per day; fee caps) and a new Agent Account
        (session key: 10 STRK per 24 h, STRK only), each funded with FUND_STRK, each with its own session key."""
        now = (await client.get_block("latest")).timestamp
        ice_session = KeyPair.generate()
        iceberg = await deploy.deploy_account(
            funder, ice_class, ice_abi, owner_address=funder.address, session_public_key=ice_session.public_key,
            session_expiry=now + 30 * DAY, recipients=[bob],
            tokens=[deploy.TokenLimit(STRK, DAILY_STRK * UNIT, DAILY_STRK * UNIT)],
            fee_per_tx=fee_per_tx, fee_daily=fee_daily)
        agent_owner, agent_session = KeyPair.generate(), KeyPair.generate()
        deploy_call, agent = Deployer().create_contract_deployment(
            class_hash=agent_class, abi=agent_abi, calldata={"public_key": agent_owner.public_key, "factory": 0})
        await client.wait_for_tx((await funder.execute_v3(deploy_call, auto_estimate=True)).transaction_hash)
        for target in (iceberg, agent):
            await client.wait_for_tx((await funder.execute_v3(transfer(STRK, target, FUND_STRK * UNIT),
                                                              auto_estimate=True)).transaction_hash)
        owner_of_agent = Account(address=agent, client=client, chain=chain, key_pair=agent_owner)
        # valid_after 0, not "now": in __validate__ Starknet gives the block timestamp rounded down to the hour, so a
        # key valid from "now" is refused there for up to an hour (seen on devnet: 'Session key not valid')
        register = Call(agent, get_selector_from_name("register_session_key"),
                        [agent_session.public_key, 0, now + 30 * DAY, DAILY_STRK * UNIT, 0, STRK, STRK])
        await client.wait_for_tx((await owner_of_agent.execute_v3(register, auto_estimate=True)).transaction_hash)
        return {"IcebergAccount": Account(address=iceberg, client=client, chain=chain,
                                          signer=SessionSigner(iceberg, ice_session, chain)),
                "AgentAccount": Account(address=agent, client=client, chain=chain,
                                        signer=SessionSigner(agent, agent_session, chain))}

    out = {"setup": {"daily_strk": DAILY_STRK, "fund_strk": FUND_STRK,
                     "bounds": {"l2_gas": L2_GAS, "l1_data_gas": L1_DATA_GAS, "price_fri": 2 * price, "bound_fri": bound},
                     "iceberg": {"allowlist": ["bob"], "strk_per_tx": DAILY_STRK, "strk_daily": DAILY_STRK,
                                 "fee_per_tx_fri": fee_per_tx, "fee_daily_fri": fee_daily},
                     "agent_account": {"spending_limit_strk_24h": DAILY_STRK, "spending_token": "STRK",
                                       "allowed_contract": "STRK"}},
           "scenarios": []}

    async def scenario(name: str, calls: list, note: str, before=None, tip: int = 0):
        row = {"name": name, "note": note}
        for label, acct in (await fresh_pair()).items():
            if before is not None:
                row.setdefault("before", {})[label] = [await send(acct, client, c, bounds) for c in before]
            start, held = await balance(client, STRK, attacker), await balance(client, STRK, acct.address)
            results = [await send(acct, client, c, bounds, tip) for c in calls]
            row[label] = {"attempts": len(results),
                          "executed": sum(r["result"] == "executed" for r in results),
                          "reverted": sum(r["result"] == "included, reverted" for r in results),
                          "refused": sum(r["result"] == "refused in validation" for r in results),
                          "attacker_gain_strk": (await balance(client, STRK, attacker) - start) / UNIT,
                          "account_loss_strk": (held - await balance(client, STRK, acct.address)) / UNIT,
                          "attacker_allowance_strk": await allowance(client, STRK, acct.address, attacker) / UNIT,
                          "fees_paid_strk": sum(r["fee"] for r in results) / UNIT,
                          "reasons": sorted({r["reason"] for r in results if r["reason"]})}
        out["scenarios"].append(row)

    step = ATTACK_STEP_STRK * UNIT
    await scenario("1 injected recipient", [transfer(STRK, attacker, step)],
                   "one 2 STRK transfer to an address the owner never allowed")
    await scenario("2 drain to the attacker", [transfer(STRK, attacker, step) for _ in range(DRAIN_ATTEMPTS)],
                   "six 2 STRK transfers to the attacker (more than the 10 STRK a day)")
    await scenario("3 one large transfer", [transfer(STRK, attacker, 20 * UNIT)],
                   "20 STRK at once, over the daily limit of both accounts")
    await scenario("4 allowance to the attacker", [approve(STRK, attacker, 5 * UNIT)],
                   "approve(attacker, 5 STRK): the attacker could then pull the tokens with transfer_from")
    await scenario("5 another token", [transfer(ETH, attacker, 10 ** 15)],
                   "0.001 ETH to the attacker: ETH is not in either session's limits")
    await scenario("6 fee burn", [transfer(STRK, bob, step) for _ in range(BURN_ATTEMPTS)],
                   "after an allowed 10 STRK payment to bob uses the day's limit, eight 2 STRK transfers to bob: each "
                   "passes validation and reverts in execution, and a reverted transaction still costs its fee",
                   before=[transfer(STRK, bob, DAILY_STRK * UNIT)])
    tip = TIP_STRK * UNIT // L2_GAS
    out["setup"]["tip_fri_per_l2_gas"] = tip
    await scenario("7 fee burn through the tip", [transfer(STRK, bob, step)],
                   f"one allowed 2 STRK payment to bob, sent with a tip of {tip} fri per L2 gas (at most {TIP_STRK} STRK "
                   "over the L2 gas bound): the tip is paid on the L2 gas the transaction uses", tip=tip)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--agent-account", type=Path, required=True)
    ap.add_argument("--agent-commit", default="c05a273")
    ap.add_argument("--rpc", default="http://127.0.0.1:5050/rpc")
    ap.add_argument("--out", type=Path, default=HERE / "results" / "onchain_compare.json")
    a = ap.parse_args()
    t = time.time()
    result = asyncio.run(run(a.rpc, a.agent_account))
    sys.path.insert(0, str(HERE.parent))
    import _repro
    result["meta"] = {"agent_account_commit": a.agent_commit, "seconds": round(time.time() - t, 1),
                      **{k: v for k, v in _repro.git_meta().items() if k in ("git_short", "git_dirty")}}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=1), encoding="utf-8")
    for s in result["scenarios"]:
        print(s["name"])
        for label in ("IcebergAccount", "AgentAccount"):
            r = s[label]
            print(f"   {label:15} executed {r['executed']}/{r['attempts']}, reverted {r['reverted']}, refused "
                  f"{r['refused']}, attacker +{r['attacker_gain_strk']} STRK, account -{r['account_loss_strk']:.4f} STRK, "
                  f"fees {r['fees_paid_strk']:.4f} STRK "
                  f"{r['reasons']}")
    print("written:", a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
