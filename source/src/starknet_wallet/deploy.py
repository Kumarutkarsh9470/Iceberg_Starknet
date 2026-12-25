"""Deploy an IcebergAccount and set up a wallet folder for it (devnet tests, scripted Sepolia deployments).

In the app the owner deploys from their own Starknet wallet (Argent or Braavos) on the owner page; these helpers
do the same steps from a starknet-py Account, for tests and for operators who hold an owner key in a script.

  declare_if_needed(owner, sierra_json, casm_json) -> class hash
  deploy_account(owner, class_hash, ...)           -> account address (through the Universal Deployer)
  write_wallet_folder(folder, ...)                 -> session keystore (encrypted), signer policy, wallet.json

The session key is generated here and only its encrypted form is written; the private key is returned to no one.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from starknet_py.common import create_sierra_compiled_contract
from starknet_py.contract import Contract
from starknet_py.hash.sierra_class_hash import compute_sierra_class_hash
from starknet_py.net.account.account import Account
from starknet_py.net.signer.key_pair import KeyPair
from starknet_py.net.udc_deployer.deployer import Deployer

import at_rest
from policy_wallet.keystore import encrypt_key, write_new

from .policy import StarknetSignerPolicy, from_base


@dataclass(frozen=True)
class TokenLimit:
    token: int
    per_tx: int          # base units
    daily: int


async def declare_if_needed(owner: Account, sierra_json: str, casm_json: str) -> tuple[int, list]:
    """(class hash, abi). Declares the class unless the network already has it."""
    compiled = create_sierra_compiled_contract(sierra_json)
    class_hash = compute_sierra_class_hash(compiled)
    abi = json.loads(compiled.abi) if isinstance(compiled.abi, str) else compiled.abi
    try:
        await owner.client.get_class_by_hash(class_hash)
        return class_hash, abi
    except Exception:   # noqa: BLE001 - not declared yet (the node answers CLASS_HASH_NOT_FOUND)
        pass
    declared = await Contract.declare_v3(owner, compiled_contract=sierra_json, compiled_contract_casm=casm_json,
                                         auto_estimate=True)
    await declared.wait_for_acceptance()
    return declared.class_hash, abi


async def deploy_account(owner: Account, class_hash: int, abi: list, *, owner_address: int, session_public_key: int,
                         session_expiry: int, recipients: list[int], tokens: list[TokenLimit], fee_per_tx: int,
                         fee_daily: int, guardian: int = 0, salt: int | None = None) -> int:
    """Deploy through the Universal Deployer from `owner`; returns the new account's address once accepted."""
    ctor = {"owner": owner_address, "guardian": guardian, "session_key": session_public_key,
            "session_expiry": session_expiry, "recipients": list(recipients),
            "tokens": [{"token": t.token, "per_tx": t.per_tx, "daily": t.daily} for t in tokens],
            "fee_per_tx": fee_per_tx, "fee_daily": fee_daily}
    call, address = Deployer().create_contract_deployment(class_hash=class_hash, abi=abi, calldata=ctor, salt=salt)
    sent = await owner.execute_v3(call, auto_estimate=True)
    await owner.client.wait_for_tx(sent.transaction_hash)
    return address


def new_session_key() -> KeyPair:
    return KeyPair.generate()


def write_wallet_folder(folder: Path, *, session: KeyPair, password: str, account: int, chain: str,
                        max_per_tx: int, daily_limit: int, session_expires_at: int | None = None) -> None:
    """The files StarknetSessionSigner reads (policy_wallet.config.Paths names): session_keystore.json (encrypted
    with `password`, bound to the session public key), signer_policy.json and wallet.json. An existing keystore
    is never overwritten."""
    folder.mkdir(parents=True, exist_ok=True)
    public = f"0x{session.public_key:064x}"
    write_new(folder / "session_keystore.json",
              encrypt_key(session.private_key.to_bytes(32, "big"), password, public))
    policy = StarknetSignerPolicy.from_json({"chain": chain, "chainId": {"starknet-sepolia": "SN_SEPOLIA"}[chain],
                                             "maxPerTx": from_base(max_per_tx), "dailyLimit": from_base(daily_limit),
                                             **({"sessionExpiresAt": session_expires_at}
                                                if session_expires_at is not None else {})})
    at_rest.write_text(folder / "signer_policy.json", json.dumps(policy.to_json(), indent=2))
    at_rest.write_text(folder / "wallet.json", json.dumps({"address": f"0x{account:064x}"}))
