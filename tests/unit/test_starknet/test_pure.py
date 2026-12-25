"""starknet_wallet pure parts: calldata, fee bounds, hashing and signing, the signer policy, revert reasons.
No network: the devnet tests (test_starknet_devnet.py) cover the node."""
import json

import pytest

from starknet_wallet import calls as C
from starknet_wallet import tx as T
from starknet_wallet.policy import StarknetSignerPolicy, chain_id_int, from_base, to_base
from starknet_wallet.rpc import revert_reason
from policy_wallet.signer_policy import PolicyFileError

STRK = 0x04718F5A0FC34CC1AF16A1CDEE98FFB20C31F5CD61D6AB07201858F4287C938D
BOB = 0x0B0B
SN_SEPOLIA = 0x534E5F5345504F4C4941


def test_transfer_calldata_round_trips():
    call = C.transfer(STRK, BOB, 3 * 2 ** 128 + 7)
    data = C.execute_calldata([call])
    assert data == [1, STRK, C.TRANSFER, 3, BOB, 7, 3]
    assert C.decode_execute(data) == [call]
    assert C.transfer_args(call) == (STRK, BOB, 3 * 2 ** 128 + 7)


@pytest.mark.parametrize("bad", [[], [1, STRK, C.TRANSFER, 3, BOB, 7], [1, STRK, C.TRANSFER, 3, BOB, 7, 3, 9],
                                 [2, STRK, C.TRANSFER, 0], ["x"]])
def test_malformed_calldata_is_refused(bad):
    with pytest.raises(C.CallError):
        C.decode_execute(bad)


def test_amount_must_be_a_u256_and_calls_hold_felts():
    with pytest.raises(C.CallError):
        C.transfer(STRK, BOB, -1)
    with pytest.raises(C.CallError):
        C.transfer(STRK, BOB, 2 ** 256)
    with pytest.raises(C.CallError):
        C.Call(C.FELT_BOUND, C.TRANSFER, ())
    with pytest.raises(C.CallError):
        C.transfer_args(C.pause(STRK))


ESTIMATE = {"l1_gas_consumed": "0x0", "l1_gas_price": "0x10", "l1_data_gas_consumed": "0x80",
            "l1_data_gas_price": "0x20", "l2_gas_consumed": "0x100000", "l2_gas_price": "0x3b9aca00",
            "overall_fee": "0x1", "unit": "FRI"}


def test_bounds_add_margins_and_the_skipped_validation():
    b = T.bounds_from_estimate(ESTIMATE, validated=False)
    assert b.l2_gas == ((0x100000 + T.VALIDATE_L2_GAS) * T.AMOUNT_MARGIN_PCT // 100,
                        0x3B9ACA00 * T.PRICE_MARGIN_PCT // 100)
    assert b.l1_data_gas == ((0x80 + T.VALIDATE_L1_DATA_GAS) * T.AMOUNT_MARGIN_PCT // 100, 0x20 * T.PRICE_MARGIN_PCT // 100)
    validated = T.bounds_from_estimate(ESTIMATE, validated=True)
    assert validated.l2_gas[0] < b.l2_gas[0]
    assert b.max_fee() == sum(a * p for a, p in (b.l1_gas, b.l1_data_gas, b.l2_gas))
    assert b.max_fee(tip=5) == b.max_fee() + 5 * b.l2_gas[0]


def test_malformed_estimate_is_refused():
    with pytest.raises(T.TxError):
        T.bounds_from_estimate({"l1_gas_consumed": "0x0"}, validated=True)


def test_hash_covers_every_signed_field_and_signature_verifies():
    b = T.bounds_from_estimate(ESTIMATE, validated=False)
    data = C.execute_calldata([C.transfer(STRK, BOB, 10)])
    h = T.tx_hash(0xACC, 3, data, b, SN_SEPOLIA)
    for changed in (T.tx_hash(0xACD, 3, data, b, SN_SEPOLIA), T.tx_hash(0xACC, 4, data, b, SN_SEPOLIA),
                    T.tx_hash(0xACC, 3, C.execute_calldata([C.transfer(STRK, BOB, 11)]), b, SN_SEPOLIA),
                    T.tx_hash(0xACC, 3, data, T.Bounds(b.l1_gas, b.l1_data_gas, (b.l2_gas[0] + 1, b.l2_gas[1])),
                              SN_SEPOLIA),
                    T.tx_hash(0xACC, 3, data, b, SN_SEPOLIA + 1), T.tx_hash(0xACC, 3, data, b, SN_SEPOLIA, tip=1),
                    T.tx_hash(0xACC, 3, data, b, SN_SEPOLIA, query=True)):
        assert changed != h
    from starknet_py.net.signer.key_pair import KeyPair
    kp = KeyPair.from_private_key(0x1234567)
    sig = T.sign(h, kp.private_key, kp.public_key)
    assert sig[0] == kp.public_key and len(sig) == 3
    with pytest.raises(T.TxError):
        T.sign(h, kp.private_key, kp.public_key + 1)


def test_broadcast_json_is_a_version_3_invoke():
    b = T.bounds_from_estimate(ESTIMATE, validated=False)
    body = T.broadcast_json(0xACC, 3, [1, 2], b, [7, 8, 9])
    assert body["type"] == "INVOKE" and body["version"] == "0x3"
    assert body["signature"] == ["0x7", "0x8", "0x9"] and body["nonce"] == "0x3"
    assert body["paymaster_data"] == [] and body["account_deployment_data"] == []
    assert T.broadcast_json(0xACC, 3, [1, 2], b, [], query=True)["version"] == hex(T.QUERY_BIT + 3)


POLICY = {"chain": "starknet-sepolia", "chainId": "SN_SEPOLIA", "maxPerTx": "5", "dailyLimit": "10"}


def test_policy_reads_and_writes_the_same_file():
    p = StarknetSignerPolicy.from_json(POLICY)
    assert p.chain_id == SN_SEPOLIA == chain_id_int("SN_SEPOLIA")
    assert (p.max_per_tx, p.daily_limit) == (5 * 10 ** 18, 10 * 10 ** 18)
    assert StarknetSignerPolicy.from_json(json.loads(json.dumps(p.to_json()))) == p


@pytest.mark.parametrize("bad", [{**POLICY, "chainId": "SN_MAIN"}, {**POLICY, "chain": "ethereum-sepolia"},
                                 {**POLICY, "extra": 1}, {k: v for k, v in POLICY.items() if k != "maxPerTx"},
                                 {**POLICY, "maxPerTx": "1e3"}, {**POLICY, "sessionExpiresAt": -1},
                                 {**POLICY, "sessionExpiresAt": True}])
def test_bad_policy_files_are_refused(bad):
    with pytest.raises(PolicyFileError):
        StarknetSignerPolicy.from_json(bad)


def test_policy_limits():
    p = StarknetSignerPolicy.from_json({**POLICY, "sessionExpiresAt": 2_000})
    assert p.check_send(5 * 10 ** 18, SN_SEPOLIA, 0, now=1_000) == (True, "")
    assert not p.check_send(5 * 10 ** 18 + 1, SN_SEPOLIA, 0, now=1_000)[0]
    assert not p.check_send(2 * 10 ** 18, SN_SEPOLIA, 9 * 10 ** 18, now=1_000)[0]
    assert not p.check_send(1, SN_SEPOLIA + 1, 0, now=1_000)[0]
    assert not p.check_send(0, SN_SEPOLIA, 0, now=1_000)[0]
    assert "expired" in p.check_send(1, SN_SEPOLIA, 0, now=2_000)[1]
    assert to_base("1.5") == 15 * 10 ** 17 and from_base(15 * 10 ** 17) == "1.5" and from_base(0) == "0"


def test_revert_reason_finds_the_account_error():
    msg = ('{"execution_error": "Transaction execution has failed: ... 0x496365626572673a206461696c79206c696d6974 '
           '(\'Iceberg: daily limit\')."}')
    assert revert_reason(msg) == "Iceberg: daily limit"
    assert revert_reason("Execution failed: ERC20: insufficient balance") == "ERC20: insufficient balance"
    assert revert_reason("nothing to see") is None
