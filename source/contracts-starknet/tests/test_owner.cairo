// Owner, guardian and timelock rules; deployment checks; SNIP-5 / SNIP-6.
use iceberg_account::account::IcebergAccount;
use iceberg_account::interfaces::{IIcebergAccountDispatcherTrait, TokenInit};
use openzeppelin::interfaces::accounts::ISRC6_ID;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_block_timestamp_global,
};
use super::common::{
    DAILY, DAY, EXPIRY, FEE_DAILY, FEE_PER_TX, IAccountEntryDispatcherTrait, PER_TX, Setup, T0,
    as_caller, balance, bob, constructor_args, deploy_token, end_caller, entry, eve, guardian,
    iceberg, once, owner, setup, stranger, zero,
};

const HOUR: u64 = 3600;

fn with_delay(s: Setup, delay: u64) {
    as_caller(s, owner());
    iceberg(s).set_delay(delay);
}

fn add_recipient_data(who: starknet::ContractAddress) -> Array<felt252> {
    array![who.into()]
}

// ------------------------------------------------------------------ deployment

#[test]
fn deployment_writes_every_rule() {
    let s = setup();
    let a = iceberg(s);
    assert(a.get_owner() == owner(), 'owner');
    assert(a.get_guardian() == guardian(), 'guardian');
    let (key, expiry) = a.get_session();
    assert(key == s.session_public && expiry == EXPIRY, 'session');
    assert(a.is_allowed_recipient(bob()) && !a.is_allowed_recipient(eve()), 'recipients');
    let (per_tx, daily) = a.get_token_limits(s.token);
    assert(per_tx == PER_TX && daily == DAILY, 'token limits');
    let (fee_per_tx, fee_daily) = a.get_fee_limits();
    assert(fee_per_tx == FEE_PER_TX && fee_daily == FEE_DAILY, 'fee limits');
    assert(a.get_delay() == 0, 'delay starts at 0');
    assert(!a.is_paused(), 'not paused');
    assert(entry(s).supports_interface(ISRC6_ID), 'SRC6');
}

fn try_deploy(args: Array<felt252>) {
    start_cheat_block_timestamp_global(T0);
    let class = declare("IcebergAccount").unwrap().contract_class();
    class.deploy(@args).unwrap();
}

#[test]
#[should_panic]
fn deployment_without_an_owner_fails() {
    try_deploy(constructor_args(zero(), zero(), 0, 0, array![], array![], 0, 0));
}

#[test]
#[should_panic]
fn a_session_without_fee_caps_fails_at_deployment() {
    try_deploy(constructor_args(owner(), zero(), 0x123, EXPIRY, array![], array![], 0, 0));
}

#[test]
#[should_panic]
fn an_expired_session_fails_at_deployment() {
    try_deploy(constructor_args(owner(), zero(), 0x123, T0, array![], array![], 10, 10));
}

#[test]
#[should_panic]
fn an_expiry_without_a_session_key_fails_at_deployment() {
    try_deploy(constructor_args(owner(), zero(), 0, EXPIRY, array![], array![], 10, 10));
}

#[test]
#[should_panic]
fn a_per_tx_limit_above_the_daily_limit_fails_at_deployment() {
    let token: starknet::ContractAddress = 'token'.try_into().unwrap();
    try_deploy(
        constructor_args(
            owner(),
            zero(),
            0,
            0,
            array![],
            array![TokenInit { token, per_tx: 10, daily: 5 }],
            0,
            0,
        ),
    );
}

#[test]
#[should_panic]
fn a_zero_recipient_fails_at_deployment() {
    try_deploy(constructor_args(owner(), zero(), 0, 0, array![zero()], array![], 0, 0));
}

#[test]
fn an_account_without_a_session_can_be_deployed() {
    try_deploy(constructor_args(owner(), zero(), 0, 0, array![], array![], 0, 0));
}

// ------------------------------------------------------------------ direct owner actions (delay 0)

#[test]
fn the_owner_sets_rules_directly_while_the_delay_is_zero() {
    let s = setup();
    as_caller(s, owner());
    let a = iceberg(s);
    a.add_recipient(eve());
    a.set_token_limits(s.token, 500, 1000);
    a.set_fee_limits(5000, 9000);
    a.set_session(0x777, EXPIRY + DAY);
    a.set_guardian(stranger());
    assert(a.is_allowed_recipient(eve()), 'recipient');
    let (per_tx, daily) = a.get_token_limits(s.token);
    assert(per_tx == 500 && daily == 1000, 'limits');
    let (key, expiry) = a.get_session();
    assert(key == 0x777 && expiry == EXPIRY + DAY, 'session');
    assert(a.get_guardian() == stranger(), 'guardian');
}

#[test]
#[should_panic(expected: 'Iceberg: not owner')]
fn a_stranger_cannot_add_a_recipient() {
    let s = setup();
    as_caller(s, stranger());
    iceberg(s).add_recipient(eve());
}

#[test]
#[should_panic(expected: 'Iceberg: not owner')]
fn the_guardian_cannot_add_a_recipient() {
    let s = setup();
    as_caller(s, guardian());
    iceberg(s).add_recipient(eve());
}

#[test]
#[should_panic(expected: 'Iceberg: not owner')]
fn a_stranger_cannot_install_a_session_key() {
    let s = setup();
    as_caller(s, stranger());
    iceberg(s).set_session(0x777, EXPIRY);
}

#[test]
#[should_panic(expected: 'Iceberg: session expired')]
fn a_session_expiring_now_cannot_be_installed() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).set_session(0x777, T0);
}

#[test]
#[should_panic(expected: 'Iceberg: bad setup')]
fn a_session_cannot_be_installed_without_fee_caps() {
    let s = setup();
    as_caller(s, owner());
    let a = iceberg(s);
    a.lower_fee_limits(0, 0);
    a.set_session(0x777, EXPIRY);
}

#[test]
fn the_owner_moves_funds_with_owner_call() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).owner_call(s.token, selector!("transfer"), array![eve().into(), 1234, 0]);
    assert(balance(s, eve()) == 1234, 'moved');
}

#[test]
fn ownership_moves_to_a_new_owner() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).transfer_ownership(stranger());
    assert(iceberg(s).get_owner() == stranger(), 'new owner');
}

#[test]
#[should_panic(expected: 'Iceberg: bad setup')]
fn the_account_cannot_own_itself() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).transfer_ownership(s.account);
}

// ------------------------------------------------------------------ the timelock

#[test]
#[should_panic(expected: 'Iceberg: must queue')]
fn with_a_delay_adding_a_recipient_must_be_queued() {
    let s = setup();
    with_delay(s, HOUR);
    iceberg(s).add_recipient(eve());
}

#[test]
#[should_panic(expected: 'Iceberg: must queue')]
fn with_a_delay_moving_funds_must_be_queued() {
    let s = setup();
    with_delay(s, HOUR);
    iceberg(s).owner_call(s.token, selector!("transfer"), array![eve().into(), 1, 0]);
}

#[test]
#[should_panic(expected: 'Iceberg: must queue')]
fn with_a_delay_unpausing_must_be_queued() {
    let s = setup();
    with_delay(s, HOUR);
    iceberg(s).pause();
    iceberg(s).unpause();
}

#[test]
#[should_panic(expected: 'Iceberg: must queue')]
fn with_a_delay_changing_the_guardian_must_be_queued() {
    let s = setup();
    with_delay(s, HOUR);
    iceberg(s).set_guardian(zero());
}

#[test]
#[should_panic(expected: 'Iceberg: must queue')]
fn with_a_delay_shortening_it_must_be_queued() {
    let s = setup();
    with_delay(s, HOUR);
    iceberg(s).set_delay(HOUR - 1);
}

#[test]
fn with_a_delay_lengthening_it_is_instant() {
    let s = setup();
    with_delay(s, HOUR);
    iceberg(s).set_delay(2 * HOUR);
    assert(iceberg(s).get_delay() == 2 * HOUR, 'longer');
}

#[test]
#[should_panic(expected: 'Iceberg: delay too long')]
fn the_delay_has_a_maximum() {
    let s = setup();
    with_delay(s, 30 * DAY + 1);
}

#[test]
fn with_a_delay_removing_power_stays_instant() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    a.remove_recipient(bob());
    a.lower_token_limits(s.token, 10, 20);
    a.lower_fee_limits(100, 200);
    a.pause();
    a.revoke_session();
    assert(!a.is_allowed_recipient(bob()), 'removed');
    assert(a.is_paused(), 'paused');
    let (key, _) = a.get_session();
    assert(key == 0, 'revoked');
}

#[test]
fn a_queued_call_runs_after_the_delay() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    let mut spy = spy_events();
    let id = a.queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    assert(id == 0 && a.queued_count() == 1, 'queued');
    let q = a.get_queued(id);
    assert(q.eta == T0 + HOUR && !q.slow && !q.executed, 'entry');
    start_cheat_block_timestamp_global(T0 + HOUR);
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("add_recipient"), add_recipient_data(eve()));
    assert(a.is_allowed_recipient(eve()), 'added');
    assert(a.get_queued(id).executed, 'marked');
    spy
        .assert_emitted(
            @array![
                (
                    s.account,
                    IcebergAccount::Event::QueuedExecuted(IcebergAccount::QueuedExecuted { id }),
                ),
            ],
        );
}

#[test]
fn a_queued_owner_call_moves_funds_after_the_delay() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    let mut data = array![];
    s.token.serialize(ref data);
    selector!("transfer").serialize(ref data);
    array![eve().into(), 77, 0].serialize(ref data);
    let id = a.queue_call(selector!("owner_call"), data.clone(), false);
    start_cheat_block_timestamp_global(T0 + HOUR);
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("owner_call"), data);
    assert(balance(s, eve()) == 77, 'moved after delay');
}

#[test]
#[should_panic(expected: 'Iceberg: not ready')]
fn a_queued_call_cannot_run_early() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    let id = a.queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    start_cheat_block_timestamp_global(T0 + HOUR - 1);
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("add_recipient"), add_recipient_data(eve()));
}

#[test]
#[should_panic(expected: 'Iceberg: data mismatch')]
fn a_queued_call_runs_only_with_the_queued_data() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    let id = a.queue_call(selector!("add_recipient"), add_recipient_data(bob()), false);
    start_cheat_block_timestamp_global(T0 + HOUR);
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("add_recipient"), add_recipient_data(eve()));
}

#[test]
#[should_panic(expected: 'Iceberg: already done')]
fn a_queued_call_runs_once() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    let id = a.queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    start_cheat_block_timestamp_global(T0 + HOUR);
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("add_recipient"), add_recipient_data(eve()));
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("add_recipient"), add_recipient_data(eve()));
}

#[test]
#[should_panic(expected: 'Iceberg: not owner')]
fn only_the_owner_queues() {
    let s = setup();
    as_caller(s, guardian());
    iceberg(s).queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
}

#[test]
#[should_panic(expected: 'Iceberg: not owner')]
fn only_the_owner_runs_a_queued_call() {
    let s = setup();
    with_delay(s, HOUR);
    let id = iceberg(s).queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    end_caller(s);
    start_cheat_block_timestamp_global(T0 + HOUR);
    once(s, stranger());
    iceberg(s).execute_queued(id, selector!("add_recipient"), add_recipient_data(eve()));
}

#[test]
#[should_panic(expected: 'Iceberg: not ready')]
fn a_delay_raised_after_queueing_applies_to_the_queued_call() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    let id = a.queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    a.set_delay(10 * HOUR);
    start_cheat_block_timestamp_global(T0 + HOUR);
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("add_recipient"), add_recipient_data(eve()));
}

#[test]
#[should_panic(expected: 'Iceberg: not ready')]
fn the_slow_path_waits_seven_times_the_delay() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    let id = a.queue_call(selector!("set_guardian"), array![stranger().into()], true);
    start_cheat_block_timestamp_global(T0 + 7 * HOUR - 1);
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("set_guardian"), array![stranger().into()]);
}

#[test]
fn the_slow_path_runs_after_seven_times_the_delay() {
    let s = setup();
    with_delay(s, HOUR);
    let a = iceberg(s);
    let id = a.queue_call(selector!("set_guardian"), array![stranger().into()], true);
    start_cheat_block_timestamp_global(T0 + 7 * HOUR);
    end_caller(s);
    once(s, owner());
    a.execute_queued(id, selector!("set_guardian"), array![stranger().into()]);
    assert(a.get_guardian() == stranger(), 'guardian replaced');
}

// ------------------------------------------------------------------ cancelling

#[test]
#[should_panic(expected: 'Iceberg: already done')]
fn the_guardian_cancels_a_queued_call() {
    let s = setup();
    with_delay(s, HOUR);
    let id = iceberg(s).queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    end_caller(s);
    as_caller(s, guardian());
    iceberg(s).cancel_queued(id);
    assert(iceberg(s).get_queued(id).cancelled, 'cancelled');
    end_caller(s);
    as_caller(s, owner());
    start_cheat_block_timestamp_global(T0 + HOUR);
    end_caller(s);
    once(s, owner());
    iceberg(s).execute_queued(id, selector!("add_recipient"), add_recipient_data(eve()));
}

#[test]
#[should_panic(expected: 'Iceberg: not authorized')]
fn with_a_guardian_the_owner_cannot_cancel() {
    let s = setup();
    with_delay(s, HOUR);
    let id = iceberg(s).queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    iceberg(s).cancel_queued(id);
}

#[test]
fn without_a_guardian_the_owner_can_cancel() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).set_guardian(zero());
    iceberg(s).set_delay(HOUR);
    let id = iceberg(s).queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    iceberg(s).cancel_queued(id);
    assert(iceberg(s).get_queued(id).cancelled, 'cancelled');
}

#[test]
#[should_panic(expected: 'Iceberg: cannot cancel slow')]
fn the_slow_path_cannot_be_cancelled() {
    let s = setup();
    with_delay(s, HOUR);
    let id = iceberg(s).queue_call(selector!("set_guardian"), array![stranger().into()], true);
    end_caller(s);
    as_caller(s, guardian());
    iceberg(s).cancel_queued(id);
}

#[test]
#[should_panic(expected: 'Iceberg: not authorized')]
fn a_stranger_cannot_cancel() {
    let s = setup();
    with_delay(s, HOUR);
    let id = iceberg(s).queue_call(selector!("add_recipient"), add_recipient_data(eve()), false);
    end_caller(s);
    as_caller(s, stranger());
    iceberg(s).cancel_queued(id);
}

// ------------------------------------------------------------------ the guardian

#[test]
fn the_guardian_freezes_and_lowers_limits() {
    let s = setup();
    as_caller(s, guardian());
    let a = iceberg(s);
    a.pause();
    a.lower_token_limits(s.token, 10, 20);
    a.lower_fee_limits(10, 20);
    assert(a.is_paused(), 'paused');
    let (per_tx, daily) = a.get_token_limits(s.token);
    assert(per_tx == 10 && daily == 20, 'lowered');
}

#[test]
#[should_panic(expected: 'Iceberg: not owner')]
fn the_guardian_cannot_unfreeze() {
    let s = setup();
    as_caller(s, guardian());
    iceberg(s).pause();
    iceberg(s).unpause();
}

#[test]
#[should_panic(expected: 'Iceberg: not owner')]
fn the_guardian_cannot_revoke_the_session() {
    let s = setup();
    as_caller(s, guardian());
    iceberg(s).revoke_session();
}

#[test]
#[should_panic(expected: 'Iceberg: not authorized')]
fn a_stranger_cannot_freeze() {
    let s = setup();
    as_caller(s, stranger());
    iceberg(s).pause();
}

#[test]
#[should_panic(expected: 'Iceberg: not lower')]
fn lower_token_limits_cannot_raise() {
    let s = setup();
    as_caller(s, guardian());
    iceberg(s).lower_token_limits(s.token, 50, 300);
}

#[test]
#[should_panic(expected: 'Iceberg: not lower')]
fn lower_token_limits_must_change_something() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).lower_token_limits(s.token, PER_TX, DAILY);
}

#[test]
#[should_panic(expected: 'Iceberg: not lower')]
fn lower_fee_limits_cannot_raise() {
    let s = setup();
    as_caller(s, guardian());
    iceberg(s).lower_fee_limits(FEE_PER_TX, FEE_DAILY + 1);
}

#[test]
#[should_panic(expected: 'Iceberg: bad setup')]
fn lowering_cannot_leave_per_tx_above_daily() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).lower_token_limits(s.token, 100, 50);
}

#[test]
fn lowering_a_token_to_zero_disallows_it() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).lower_token_limits(s.token, 0, 0);
    assert(iceberg(s).token_remaining_today(s.token) == 0, 'disallowed');
}

#[test]
fn the_owner_unfreezes_directly_while_the_delay_is_zero() {
    let s = setup();
    as_caller(s, owner());
    iceberg(s).pause();
    iceberg(s).unpause();
    assert(!iceberg(s).is_paused(), 'unpaused');
}

// ------------------------------------------------------------------ views

#[test]
fn remaining_today_is_zero_when_frozen_expired_or_not_allowed() {
    let s = setup();
    let a = iceberg(s);
    assert(a.token_remaining_today(s.token) == DAILY, 'full');
    assert(a.token_remaining_today(deploy_token()) == 0, 'not allowed');
    start_cheat_block_timestamp_global(EXPIRY);
    assert(a.token_remaining_today(s.token) == 0, 'expired');
    start_cheat_block_timestamp_global(T0);
    as_caller(s, owner());
    a.pause();
    assert(a.token_remaining_today(s.token) == 0, 'paused');
}

#[test]
#[should_panic(expected: 'Iceberg: no such queued call')]
fn reading_a_missing_queued_call_fails() {
    let s = setup();
    iceberg(s).get_queued(0);
}

// ------------------------------------------------------------------ SNIP-6

#[test]
fn off_chain_signatures_are_checked_by_the_owner_account() {
    start_cheat_block_timestamp_global(T0);
    let owner_class = declare("MockOwnerAccount").unwrap().contract_class();
    let (owner_account, _) = owner_class.deploy(@array![0x600d]).unwrap();
    let class = declare("IcebergAccount").unwrap().contract_class();
    let (account, _) = class
        .deploy(@constructor_args(owner_account, zero(), 0, 0, array![], array![], 0, 0))
        .unwrap();
    let s = Setup { account, token: zero(), session_public: 0 };
    assert(
        entry(s).is_valid_signature(0x600d, array![1, 2]) == starknet::VALIDATED, 'owner signed',
    );
    assert(entry(s).is_valid_signature(0xbad, array![1, 2]) == 0, 'not signed');
}

#[test]
fn off_chain_signatures_fail_closed_when_the_owner_contract_has_no_snip6() {
    start_cheat_block_timestamp_global(T0);
    let not_an_account = deploy_token();
    let class = declare("IcebergAccount").unwrap().contract_class();
    let (account, _) = class
        .deploy(@constructor_args(not_an_account, zero(), 0, 0, array![], array![], 0, 0))
        .unwrap();
    let s = Setup { account, token: zero(), session_public: 0 };
    assert(entry(s).is_valid_signature(0x600d, array![1, 2]) == 0, 'no SNIP-6');
}
