// The session key's transactions: what passes __validate__ / __execute__ and what does not.
use iceberg_account::account::IcebergAccount;
use iceberg_account::interfaces::IIcebergAccountDispatcherTrait;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_account_deployment_data_global, start_cheat_block_timestamp_global,
    start_cheat_paymaster_data_global, start_cheat_resource_bounds_global,
    start_cheat_signature_global, start_cheat_tip_global, start_cheat_transaction_version_global,
};
use starknet::account::Call;
use super::common::{
    DAY, EXPIRY, FEE_DAILY, IAccountEntryDispatcherTrait, OTHER_SECRET, PER_TX, QUERY_V3,
    SESSION_SECRET, Setup, T0, as_caller, balance, bob, bounds, end_caller, entry, eve, exec,
    guardian, iceberg, owner, run, self_call, session_tx, setup, transfer_call,
};

fn pay(s: Setup, amount: u256) {
    session_tx(s, SESSION_SECRET);
    run(s, array![transfer_call(s.token, bob(), amount)]);
}

// ------------------------------------------------------------------ the allowed path

#[test]
fn a_transfer_to_an_allowed_recipient_within_limits_goes_through() {
    let s = setup();
    let mut spy = spy_events();
    pay(s, 60);
    assert(balance(s, bob()) == 60, 'bob paid');
    assert(balance(s, s.account) == 10_000 - 60, 'account debited');
    assert(iceberg(s).get_token_spent_today(s.token) == 60, 'spent counted');
    assert(iceberg(s).token_remaining_today(s.token) == 250 - 60, 'remaining');
    spy
        .assert_emitted(
            @array![
                (
                    s.account,
                    IcebergAccount::Event::TokenSent(
                        IcebergAccount::TokenSent { token: s.token, recipient: bob(), amount: 60 },
                    ),
                ),
            ],
        );
}

#[test]
fn several_transfers_in_one_transaction_are_each_counted() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    run(s, array![transfer_call(s.token, bob(), 50), transfer_call(s.token, bob(), 70)]);
    assert(balance(s, bob()) == 120, 'both paid');
    assert(iceberg(s).get_token_spent_today(s.token) == 120, 'both counted');
}

#[test]
fn the_daily_limit_resets_the_next_utc_day() {
    let s = setup();
    pay(s, 100);
    pay(s, 100);
    start_cheat_block_timestamp_global(T0 + DAY);
    pay(s, 100);
    assert(iceberg(s).get_token_spent_today(s.token) == 100, 'new day');
    assert(balance(s, bob()) == 300, 'paid three times');
}

#[test]
fn a_simulation_query_version_3_is_accepted() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_transaction_version_global(QUERY_V3);
    run(s, array![transfer_call(s.token, bob(), 10)]);
    assert(balance(s, bob()) == 10, 'paid');
}

// ------------------------------------------------------------------ recipients, tokens, calls

#[test]
#[should_panic(expected: 'Iceberg: recipient not allowed')]
fn a_recipient_not_on_the_allowlist_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, eve(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: recipient not allowed')]
fn a_recipient_not_on_the_allowlist_is_refused_in_execute_too() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    exec(s, array![transfer_call(s.token, eve(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: token not allowed')]
fn a_token_the_owner_did_not_allow_is_refused() {
    let s = setup();
    let other = super::common::deploy_token();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(other, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: call not allowed')]
fn approve_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    let approve = Call {
        to: s.token, selector: selector!("approve"), calldata: array![bob().into(), 10, 0].span(),
    };
    entry(s).__validate__(array![approve]);
}

#[test]
#[should_panic(expected: 'Iceberg: call not allowed')]
fn transfer_from_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    let call = Call {
        to: s.token,
        selector: selector!("transfer_from"),
        calldata: array![s.account.into(), bob().into(), 10, 0].span(),
    };
    entry(s).__validate__(array![call]);
}

#[test]
#[should_panic(expected: 'Iceberg: bad transfer data')]
fn transfer_calldata_of_the_wrong_length_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    let call = Call {
        to: s.token,
        selector: selector!("transfer"),
        calldata: array![bob().into(), 10, 0, 0].span(),
    };
    entry(s).__validate__(array![call]);
}

#[test]
#[should_panic(expected: 'Iceberg: bad transfer data')]
fn an_amount_word_above_u128_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    let call = Call {
        to: s.token,
        selector: selector!("transfer"),
        calldata: array![bob().into(), 0x100000000000000000000000000000000, 0].span(),
    };
    entry(s).__validate__(array![call]);
}

#[test]
#[should_panic(expected: 'Iceberg: zero amount')]
fn a_zero_amount_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, bob(), 0)]);
}

#[test]
#[should_panic(expected: 'Iceberg: no calls')]
fn an_empty_transaction_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![]);
}

#[test]
#[should_panic(expected: 'Iceberg: too many calls')]
fn more_than_eight_calls_are_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    let mut calls = array![];
    for _ in 0..9_u32 {
        calls.append(transfer_call(s.token, bob(), 1));
    }
    entry(s).__validate__(calls);
}

// ------------------------------------------------------------------ limits

#[test]
#[should_panic(expected: 'Iceberg: per-tx limit')]
fn an_amount_above_the_per_transaction_limit_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, bob(), PER_TX + 1)]);
}

#[test]
#[should_panic(expected: 'Iceberg: daily limit')]
fn the_daily_limit_stops_the_third_payment() {
    let s = setup();
    pay(s, 100);
    pay(s, 100);
    pay(s, 51);
}

#[test]
#[should_panic(expected: 'Iceberg: daily limit')]
fn splitting_inside_one_transaction_does_not_escape_the_daily_limit() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    run(
        s,
        array![
            transfer_call(s.token, bob(), 100), transfer_call(s.token, bob(), 100),
            transfer_call(s.token, bob(), 100),
        ],
    );
}

// ------------------------------------------------------------------ signature and transaction
// fields

#[test]
#[should_panic(expected: 'Iceberg: bad signature')]
fn a_signature_by_another_key_is_refused() {
    let s = setup();
    session_tx(s, OTHER_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: bad signature')]
fn a_signature_that_does_not_match_the_hash_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_signature_global(array![s.session_public, 1, 2].span());
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: bad signature length')]
fn a_two_element_signature_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_signature_global(array![1, 2].span());
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: tx version not 3')]
fn a_version_1_transaction_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_transaction_version_global(1);
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: paymaster data')]
fn paymaster_data_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_paymaster_data_global(array![1].span());
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: deployment data')]
fn account_deployment_data_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_account_deployment_data_global(array![1].span());
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: invalid caller')]
fn execute_from_another_contract_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    as_caller(s, eve());
    entry(s).__execute__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: declare not allowed')]
fn declare_is_refused() {
    let s = setup();
    entry(s).__validate_declare__(0x123);
}

// ------------------------------------------------------------------ session state

#[test]
#[should_panic(expected: 'Iceberg: session expired')]
fn an_expired_session_is_refused() {
    let s = setup();
    start_cheat_block_timestamp_global(EXPIRY);
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: session expired')]
fn an_expired_session_is_refused_in_execute_too() {
    let s = setup();
    start_cheat_block_timestamp_global(EXPIRY + 1);
    session_tx(s, SESSION_SECRET);
    exec(s, array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: paused')]
fn a_frozen_account_refuses_the_session_key() {
    let s = setup();
    as_caller(s, guardian());
    iceberg(s).pause();
    end_caller(s);
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: no session')]
fn a_revoked_session_is_refused() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).revoke_session();
    end_caller(s);
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: recipient not allowed')]
fn a_recipient_removed_by_the_owner_is_refused() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).remove_recipient(bob());
    end_caller(s);
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

// ------------------------------------------------------------------ calls to the account itself

#[test]
fn the_session_key_can_freeze_the_account() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    run(s, array![self_call(s.account, selector!("pause"), array![])]);
    assert(iceberg(s).is_paused(), 'paused');
}

#[test]
fn the_session_key_can_lower_a_token_limit() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    let token: felt252 = s.token.into();
    run(
        s,
        array![self_call(s.account, selector!("lower_token_limits"), array![token, 50, 0, 200, 0])],
    );
    let (per_tx, daily) = iceberg(s).get_token_limits(s.token);
    assert(per_tx == 50 && daily == 200, 'lowered');
}

#[test]
fn the_session_key_can_revoke_itself() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    run(s, array![self_call(s.account, selector!("revoke_session"), array![])]);
    let (key, _) = iceberg(s).get_session();
    assert(key == 0, 'revoked');
}

#[test]
#[should_panic(expected: 'Iceberg: call not allowed')]
fn the_session_key_cannot_add_a_recipient() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s)
        .__validate__(
            array![self_call(s.account, selector!("add_recipient"), array![eve().into()])],
        );
}

#[test]
#[should_panic(expected: 'Iceberg: call not allowed')]
fn the_session_key_cannot_raise_limits() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    let token: felt252 = s.token.into();
    entry(s)
        .__validate__(
            array![
                self_call(
                    s.account, selector!("set_token_limits"), array![token, 1000, 0, 1000, 0],
                ),
            ],
        );
}

#[test]
#[should_panic(expected: 'Iceberg: call not allowed')]
fn the_session_key_cannot_move_funds_through_owner_call() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![self_call(s.account, selector!("owner_call"), array![])]);
}

#[test]
#[should_panic(expected: 'Iceberg: call not allowed')]
fn the_session_key_cannot_run_a_queued_call() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s)
        .__validate__(array![self_call(s.account, selector!("execute_queued"), array![0, 0, 0])]);
}

#[test]
#[should_panic(expected: 'Iceberg: call not allowed')]
fn the_session_key_cannot_unpause() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![self_call(s.account, selector!("unpause"), array![])]);
}

// ------------------------------------------------------------------ fees

#[test]
#[should_panic(expected: 'Iceberg: fee per-tx cap')]
fn a_fee_bound_above_the_per_transaction_cap_is_refused() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_resource_bounds_global(bounds(1001, 1));
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
#[should_panic(expected: 'Iceberg: fee per-tx cap')]
fn the_tip_counts_toward_the_fee_bound() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    // 500 x 1 + tip 2 x 500 L2 gas = 1500 > 1000
    start_cheat_resource_bounds_global(bounds(500, 1));
    start_cheat_tip_global(2);
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
}

#[test]
fn every_resource_counts_toward_the_fee_bound() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    let b = array![
        starknet::ResourcesBounds { resource: 'L1_GAS', max_amount: 3, max_price_per_unit: 100 },
        starknet::ResourcesBounds { resource: 'L2_GAS', max_amount: 200, max_price_per_unit: 1 },
        starknet::ResourcesBounds { resource: 'L1_DATA', max_amount: 1, max_price_per_unit: 100 },
    ];
    start_cheat_resource_bounds_global(b.span());
    entry(s).__validate__(array![transfer_call(s.token, bob(), 10)]);
    assert(iceberg(s).get_fee_spent_today() == 300 + 200 + 100, 'all resources');
}

#[test]
#[should_panic(expected: 'Iceberg: fee daily cap')]
fn the_daily_fee_cap_stops_validation() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_resource_bounds_global(bounds(1000, 1));
    let e = entry(s);
    e.__validate__(array![transfer_call(s.token, bob(), 1)]);
    e.__validate__(array![transfer_call(s.token, bob(), 1)]);
    // 3000 > 2500
    e.__validate__(array![transfer_call(s.token, bob(), 1)]);
}

#[test]
fn fees_are_charged_in_validate_even_when_execution_would_fail() {
    // The protocol keeps validation's changes when execution reverts; the counter lives in
    // __validate__.
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_resource_bounds_global(bounds(1000, 1));
    entry(s).__validate__(array![transfer_call(s.token, bob(), 1)]);
    assert(iceberg(s).get_fee_spent_today() == 1000, 'charged');
}

#[test]
fn the_daily_fee_cap_resets_the_next_day() {
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_resource_bounds_global(bounds(1000, 1));
    let e = entry(s);
    e.__validate__(array![transfer_call(s.token, bob(), 1)]);
    e.__validate__(array![transfer_call(s.token, bob(), 1)]);
    start_cheat_block_timestamp_global(T0 + DAY);
    e.__validate__(array![transfer_call(s.token, bob(), 1)]);
    assert(iceberg(s).get_fee_spent_today() == 1000, 'new day');
    assert(FEE_DAILY == 2500, 'fee daily');
}

// ------------------------------------------------------------------ token answers

#[test]
#[should_panic(expected: 'Iceberg: transfer failed')]
fn a_token_answering_false_fails_the_transaction() {
    let s = setup();
    let false_token = {
        let class = declare("FalseToken").unwrap().contract_class();
        let (addr, _) = class.deploy(@array![]).unwrap();
        addr
    };
    as_caller(s, owner());
    iceberg(s).set_token_limits(false_token, 100, 100);
    end_caller(s);
    session_tx(s, SESSION_SECRET);
    run(s, array![transfer_call(false_token, bob(), 10)]);
}
