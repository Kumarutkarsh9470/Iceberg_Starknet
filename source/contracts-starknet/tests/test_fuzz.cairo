// Property tests: random amounts, recipients, fee bounds and payment sequences.
use iceberg_account::interfaces::IIcebergAccountDispatcherTrait;
use snforge_std::{
    CheatSpan, cheat_caller_address, start_cheat_block_timestamp_global,
    start_cheat_resource_bounds_global,
};
use starknet::ContractAddress;
use super::common::{
    DAILY, DAY, FEE_PER_TX, IAccountEntryDispatcherTrait, IAccountEntrySafeDispatcher,
    IAccountEntrySafeDispatcherTrait, PER_TX, SESSION_SECRET, Setup, T0, balance, bob, bounds,
    entry, iceberg, run, session_tx, setup, transfer_call, zero,
};

#[test]
#[fuzzer]
fn any_amount_up_to_the_per_tx_limit_reaches_an_allowed_recipient(raw: u128) {
    let amount: u256 = (raw % 100 + 1).into(); // 1..=100 = PER_TX
    let s = setup();
    session_tx(s, SESSION_SECRET);
    run(s, array![transfer_call(s.token, bob(), amount)]);
    assert(balance(s, bob()) == amount, 'paid');
}

#[test]
#[fuzzer]
#[should_panic(expected: 'Iceberg: per-tx limit')]
fn any_amount_above_the_per_tx_limit_is_refused(raw: u128) {
    let amount: u256 = PER_TX + (raw % 1_000_000_000 + 1).into();
    let s = setup();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, bob(), amount)]);
}

#[test]
#[fuzzer]
#[should_panic(expected: 'Iceberg: recipient not allowed')]
fn any_recipient_but_the_allowed_one_is_refused(raw: felt252) {
    let s = setup();
    let candidate: u256 = raw.into();
    // Any address below 2^251 other than bob's.
    let mut addr_felt: felt252 =
        (candidate % 0x800000000000000000000000000000000000000000000000000000000000000)
        .try_into()
        .unwrap();
    if addr_felt == bob().into() {
        addr_felt += 1;
    }
    let to: ContractAddress = addr_felt.try_into().unwrap();
    session_tx(s, SESSION_SECRET);
    entry(s).__validate__(array![transfer_call(s.token, to, 10)]);
}

#[test]
#[fuzzer]
fn a_fee_bound_up_to_the_cap_is_accepted(raw: u64) {
    let amount = raw % (FEE_PER_TX.try_into().unwrap()) + 1;
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_resource_bounds_global(bounds(amount, 1));
    entry(s).__validate__(array![transfer_call(s.token, bob(), 1)]);
    assert(iceberg(s).get_fee_spent_today() == amount.into(), 'charged');
}

#[test]
#[fuzzer]
#[should_panic(expected: 'Iceberg: fee per-tx cap')]
fn a_fee_bound_above_the_cap_is_refused(raw: u64, price: u128) {
    let p = price % 1_000_000 + 1;
    let amount: u64 = (FEE_PER_TX / p).try_into().unwrap() + 1 + raw % 1000;
    let s = setup();
    session_tx(s, SESSION_SECRET);
    start_cheat_resource_bounds_global(bounds(amount, p));
    entry(s).__validate__(array![transfer_call(s.token, bob(), 1)]);
}

/// Pay `amount` through validate + execute with safe dispatchers: true if it went through.
#[feature("safe_dispatcher")]
fn try_pay(s: Setup, amount: u256) -> bool {
    session_tx(s, SESSION_SECRET);
    start_cheat_resource_bounds_global(bounds(1, 1));
    let safe = IAccountEntrySafeDispatcher { contract_address: s.account };
    let calls = array![transfer_call(s.token, bob(), amount)];
    match safe.__validate__(calls.clone()) {
        Result::Ok(_) => {},
        Result::Err(_) => { return false; },
    }
    cheat_caller_address(s.account, zero(), CheatSpan::TargetCalls(1));
    match safe.__execute__(calls) {
        Result::Ok(_) => true,
        Result::Err(_) => false,
    }
}

#[test]
#[fuzzer]
fn whatever_the_sequence_a_day_never_pays_more_than_the_daily_limit(
    a: u128, b: u128, c: u128, d: u128, e: u128,
) {
    let s = setup();
    let mut paid: u256 = 0;
    for raw in array![a, b, c, d, e] {
        let amount: u256 = (raw % 120 + 1).into(); // sometimes above PER_TX (100)
        let expected = amount <= PER_TX && paid + amount <= DAILY;
        let ok = try_pay(s, amount);
        assert(ok == expected, 'unexpected outcome');
        if ok {
            paid += amount;
        }
    }
    assert(paid <= DAILY, 'over daily');
    assert(balance(s, bob()) == paid, 'balance matches');
    assert(iceberg(s).get_token_spent_today(s.token) == paid, 'counter matches');
    // The next day starts from zero.
    start_cheat_block_timestamp_global(T0 + DAY);
    assert(iceberg(s).get_token_spent_today(s.token) == 0, 'next day');
}
