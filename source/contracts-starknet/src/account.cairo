// SPDX-License-Identifier: MIT
//
// IcebergAccount: the Starknet account an AI agent pays from, within limits its owner set on-chain.
//
// Rules carried over from Iceberg's PolicyWallet (Solidity) and enforced here:
//   * The OWNER is the user's own Starknet wallet account (Argent, Braavos...). It sets the rules
//   by calling this
//     contract; it never signs this account's transactions.
//   * The SESSION KEY (a Stark key held, encrypted, by the Iceberg signer) signs this account's
//   transactions and
//     can do exactly one thing: send an owner-allowed token to an owner-allowed recipient, within a
//     per-transaction and a daily limit per token, before its expiry, while the account is not
//     frozen. It may also make the account safer (freeze, lower limits, revoke itself). Every fee
//     it pays is capped per transaction and per day.
//   * Every owner action that ADDS power waits `delay` once the delay is on (queue_call /
//   execute_queued); the
//     GUARDIAN can cancel it. Actions that only remove power are instant. The slow path
//     (SLOW_FACTOR x delay, not cancellable) breaks a deadlock when the guardian key is lost or
//     stolen.
//
// Parts derived from AgentAccount (github.com/keep-starknet-strange/starknet-agentic,
// contracts/agent-account, commit c05a273, MIT License, Copyright (c) the starknet-agentic
// contributors): the session signature convention [session_public_key, r, s], the
// transaction-version check, the call loop and the cap on calls per session transaction. See
// NOTICE.

#[starknet::contract(account)]
pub mod IcebergAccount {
    use core::ecdsa::check_ecdsa_signature;
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use openzeppelin::interfaces::accounts::ISRC6_ID;
    use openzeppelin::introspection::src5::SRC5Component;
    use starknet::account::Call;
    use starknet::storage::*;
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        ContractAddress, SyscallResultTrait, TxInfo, get_block_timestamp, get_caller_address,
        get_contract_address, get_tx_info,
    };
    use crate::interfaces::{IIcebergAccount, QueuedCall, TokenInit};

    // TUNABLE PARAMETERS (part of the deployed class)
    /// Most calls one session-key transaction may carry.
    pub const MAX_SESSION_CALLS: u32 = 8;
    /// Longest owner delay.
    pub const MAX_DELAY: u64 = 30 * 86400;
    /// The slow path waits this many times the delay.
    pub const SLOW_FACTOR: u64 = 7;
    /// Seconds in one limit period (a UTC day, as in PolicyWallet).
    pub const DAY: u64 = 86400;

    /// Transaction version 3 (fees in STRK, resource bounds), and its simulation form.
    const TX_V3: felt252 = 3;
    const QUERY_OFFSET: felt252 = 0x100000000000000000000000000000000;

    /// ERC-20 `transfer(recipient, amount)`. The only call the session key may make to another
    /// contract.
    pub const TRANSFER_SELECTOR: felt252 = selector!("transfer");

    pub mod Errors {
        pub const NOT_OWNER: felt252 = 'Iceberg: not owner';
        pub const MUST_QUEUE: felt252 = 'Iceberg: must queue';
        pub const NOT_AUTHORIZED: felt252 = 'Iceberg: not authorized';
        pub const ZERO_ADDRESS: felt252 = 'Iceberg: zero address';
        pub const BAD_SETUP: felt252 = 'Iceberg: bad setup';
        pub const NOT_LOWER: felt252 = 'Iceberg: not lower';
        pub const BAD_SIG: felt252 = 'Iceberg: bad signature';
        pub const BAD_SIG_LEN: felt252 = 'Iceberg: bad signature length';
        pub const NO_SESSION: felt252 = 'Iceberg: no session';
        pub const SESSION_EXPIRED: felt252 = 'Iceberg: session expired';
        pub const PAUSED: felt252 = 'Iceberg: paused';
        pub const BAD_TX_VERSION: felt252 = 'Iceberg: tx version not 3';
        pub const PAYMASTER: felt252 = 'Iceberg: paymaster data';
        pub const DEPLOY_DATA: felt252 = 'Iceberg: deployment data';
        pub const NO_CALLS: felt252 = 'Iceberg: no calls';
        pub const TOO_MANY_CALLS: felt252 = 'Iceberg: too many calls';
        pub const CALL_NOT_ALLOWED: felt252 = 'Iceberg: call not allowed';
        pub const TOKEN_NOT_ALLOWED: felt252 = 'Iceberg: token not allowed';
        pub const BAD_TRANSFER_DATA: felt252 = 'Iceberg: bad transfer data';
        pub const RECIPIENT_NOT_ALLOWED: felt252 = 'Iceberg: recipient not allowed';
        pub const ZERO_AMOUNT: felt252 = 'Iceberg: zero amount';
        pub const PER_TX_LIMIT: felt252 = 'Iceberg: per-tx limit';
        pub const DAILY_LIMIT: felt252 = 'Iceberg: daily limit';
        pub const FEE_PER_TX: felt252 = 'Iceberg: fee per-tx cap';
        pub const FEE_DAILY: felt252 = 'Iceberg: fee daily cap';
        pub const TRANSFER_FAILED: felt252 = 'Iceberg: transfer failed';
        pub const INVALID_CALLER: felt252 = 'Iceberg: invalid caller';
        pub const DECLARE: felt252 = 'Iceberg: declare not allowed';
        pub const DELAY_TOO_LONG: felt252 = 'Iceberg: delay too long';
        pub const NO_SUCH_QUEUED: felt252 = 'Iceberg: no such queued call';
        pub const ALREADY_DONE: felt252 = 'Iceberg: already done';
        pub const DATA_MISMATCH: felt252 = 'Iceberg: data mismatch';
        pub const NOT_READY: felt252 = 'Iceberg: not ready';
        pub const CANNOT_CANCEL: felt252 = 'Iceberg: cannot cancel slow';
    }

    component!(path: SRC5Component, storage: src5, event: SRC5Event);

    #[abi(embed_v0)]
    impl SRC5Impl = SRC5Component::SRC5Impl<ContractState>;
    impl SRC5InternalImpl = SRC5Component::InternalImpl<ContractState>;

    #[storage]
    struct Storage {
        #[substorage(v0)]
        src5: SRC5Component::Storage,
        owner: ContractAddress,
        guardian: ContractAddress,
        session_key: felt252,
        session_expiry: u64,
        paused: bool,
        recipients: Map<ContractAddress, bool>,
        token_per_tx: Map<ContractAddress, u256>,
        token_daily: Map<ContractAddress, u256>,
        /// Day index (timestamp / DAY) of `token_spent`.
        token_day: Map<ContractAddress, u64>,
        token_spent: Map<ContractAddress, u256>,
        fee_per_tx: u128,
        fee_daily: u128,
        fee_day: u64,
        fee_spent: u128,
        delay: u64,
        queued: Map<u64, QueuedCall>,
        queued_len: u64,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        #[flat]
        SRC5Event: SRC5Component::Event,
        OwnershipTransferred: OwnershipTransferred,
        SessionSet: SessionSet,
        SessionRevoked: SessionRevoked,
        RecipientSet: RecipientSet,
        TokenLimitsSet: TokenLimitsSet,
        FeeLimitsSet: FeeLimitsSet,
        Paused: Paused,
        Unpaused: Unpaused,
        GuardianSet: GuardianSet,
        DelaySet: DelaySet,
        CallQueued: CallQueued,
        QueuedExecuted: QueuedExecuted,
        QueuedCancelled: QueuedCancelled,
        TokenSent: TokenSent,
        OwnerCalled: OwnerCalled,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OwnershipTransferred {
        #[key]
        pub previous_owner: ContractAddress,
        #[key]
        pub new_owner: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    pub struct SessionSet {
        #[key]
        pub public_key: felt252,
        pub expiry: u64,
    }
    #[derive(Drop, starknet::Event)]
    pub struct SessionRevoked {
        #[key]
        pub public_key: felt252,
        pub by: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    pub struct RecipientSet {
        #[key]
        pub recipient: ContractAddress,
        pub allowed: bool,
    }
    #[derive(Drop, starknet::Event)]
    pub struct TokenLimitsSet {
        #[key]
        pub token: ContractAddress,
        pub per_tx: u256,
        pub daily: u256,
        pub by: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    pub struct FeeLimitsSet {
        pub per_tx: u128,
        pub daily: u128,
        pub by: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    pub struct Paused {
        pub by: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    pub struct Unpaused {
        pub by: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    pub struct GuardianSet {
        #[key]
        pub guardian: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    pub struct DelaySet {
        pub delay: u64,
    }
    #[derive(Drop, starknet::Event)]
    pub struct CallQueued {
        #[key]
        pub id: u64,
        pub selector: felt252,
        pub calldata: Span<felt252>,
        pub eta: u64,
        pub slow: bool,
    }
    #[derive(Drop, starknet::Event)]
    pub struct QueuedExecuted {
        #[key]
        pub id: u64,
    }
    #[derive(Drop, starknet::Event)]
    pub struct QueuedCancelled {
        #[key]
        pub id: u64,
        pub by: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    pub struct TokenSent {
        #[key]
        pub token: ContractAddress,
        #[key]
        pub recipient: ContractAddress,
        pub amount: u256,
    }
    #[derive(Drop, starknet::Event)]
    pub struct OwnerCalled {
        #[key]
        pub to: ContractAddress,
        pub selector: felt252,
    }

    /// Deploy and set up in one transaction, from the owner's wallet through the Universal
    /// Deployer.
    /// The delay starts at 0 (first setup); the owner turns it on with `set_delay` once the rules
    /// are right.
    /// session_key 0 = no session yet. guardian 0 = none.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        owner: ContractAddress,
        guardian: ContractAddress,
        session_key: felt252,
        session_expiry: u64,
        recipients: Array<ContractAddress>,
        tokens: Array<TokenInit>,
        fee_per_tx: u128,
        fee_daily: u128,
    ) {
        assert(owner.is_non_zero(), Errors::ZERO_ADDRESS);
        self.src5.register_interface(ISRC6_ID);
        self.owner.write(owner);
        self.emit(OwnershipTransferred { previous_owner: Zero::zero(), new_owner: owner });
        for r in recipients {
            self._set_recipient(r, true);
        }
        for t in tokens {
            assert(t.token.is_non_zero(), Errors::ZERO_ADDRESS);
            assert(t.per_tx.is_non_zero() && t.daily.is_non_zero(), Errors::BAD_SETUP);
            self._set_token_limits(t.token, t.per_tx, t.daily);
        }
        if fee_per_tx != 0 || fee_daily != 0 {
            self._set_fee_limits(fee_per_tx, fee_daily);
        }
        if guardian.is_non_zero() {
            self.guardian.write(guardian);
            self.emit(GuardianSet { guardian });
        }
        if session_key != 0 {
            self._set_session(session_key, session_expiry);
        } else {
            assert(session_expiry == 0, Errors::BAD_SETUP);
        }
    }

    // ------------------------------------------------------------------ account entry points

    #[abi(per_item)]
    #[generate_trait]
    impl AccountEntryPoints of AccountEntryPointsTrait {
        /// Only session-key transactions exist: signature [session_public_key, r, s].
        /// Static rules are checked here, before any fee is owed for execution; the fee cap is
        /// charged here too, because if `__execute__` reverts the fee is still paid and only
        /// execution's changes are undone.
        #[external(v0)]
        fn __validate__(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx = get_tx_info().unbox();
            let signature = tx.signature;
            assert(signature.len() == 3, Errors::BAD_SIG_LEN);
            let key = *signature.at(0);
            assert(
                check_ecdsa_signature(tx.transaction_hash, key, *signature.at(1), *signature.at(2)),
                Errors::BAD_SIG,
            );
            self._check_session_tx(@tx, calls.span());
            self._charge_fee(@tx);
            starknet::VALIDATED
        }

        /// Runs a session-key transaction: every rule is checked again with the exact block time,
        /// each transfer is counted against its token's daily limit before it is made, and its
        /// result is checked.
        #[external(v0)]
        fn __execute__(ref self: ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
            assert(get_caller_address().is_zero(), Errors::INVALID_CALLER);
            let tx = get_tx_info().unbox();
            assert(tx.signature.len() == 3, Errors::BAD_SIG_LEN);
            self._check_session_tx(@tx, calls.span());
            let this = get_contract_address();
            let mut results = array![];
            for call in calls.span() {
                let Call { to, selector, calldata } = *call;
                if to == this {
                    // pause / revoke_session / lower_* (checked above): they make the account
                    // safer.
                    results.append(call_contract_syscall(to, selector, calldata).unwrap_syscall());
                } else {
                    let (recipient, amount) = self._transfer_args(to, calldata);
                    self._record_spend(to, amount);
                    let ret = call_contract_syscall(to, selector, calldata).unwrap_syscall();
                    // A token that answers must answer true; OpenZeppelin ERC-20s answer [1] or
                    // panic.
                    if ret.len() != 0 {
                        assert(ret.len() == 1 && *ret.at(0) == 1, Errors::TRANSFER_FAILED);
                    }
                    self.emit(TokenSent { token: to, recipient, amount });
                    results.append(ret);
                }
            }
            results
        }

        /// This account cannot declare classes (the session key has no business doing so).
        #[external(v0)]
        fn __validate_declare__(self: @ContractState, class_hash: felt252) -> felt252 {
            let _ = class_hash;
            core::panic_with_felt252(Errors::DECLARE)
        }

        /// SNIP-6 off-chain signatures are the owner's: forwarded to the owner account. Session
        /// keys never sign messages for this account.
        #[external(v0)]
        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            let mut calldata = array![hash];
            signature.serialize(ref calldata);
            match call_contract_syscall(
                self.owner.read(), selector!("is_valid_signature"), calldata.span(),
            ) {
                Result::Ok(ret) => if ret.len() == 1 && *ret.at(0) == starknet::VALIDATED {
                    starknet::VALIDATED
                } else {
                    0
                },
                Result::Err(_) => 0,
            }
        }

        #[external(v0)]
        fn isValidSignature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            Self::is_valid_signature(self, hash, signature)
        }
    }

    // ------------------------------------------------------------------ rules and settings

    #[abi(embed_v0)]
    impl IcebergAccountImpl of IIcebergAccount<ContractState> {
        fn get_owner(self: @ContractState) -> ContractAddress {
            self.owner.read()
        }
        fn get_guardian(self: @ContractState) -> ContractAddress {
            self.guardian.read()
        }
        fn get_session(self: @ContractState) -> (felt252, u64) {
            (self.session_key.read(), self.session_expiry.read())
        }
        fn is_paused(self: @ContractState) -> bool {
            self.paused.read()
        }
        fn is_allowed_recipient(self: @ContractState, recipient: ContractAddress) -> bool {
            self.recipients.entry(recipient).read()
        }
        fn get_token_limits(self: @ContractState, token: ContractAddress) -> (u256, u256) {
            (self.token_per_tx.entry(token).read(), self.token_daily.entry(token).read())
        }
        fn get_token_spent_today(self: @ContractState, token: ContractAddress) -> u256 {
            if self.token_day.entry(token).read() == get_block_timestamp() / DAY {
                self.token_spent.entry(token).read()
            } else {
                0
            }
        }
        fn token_remaining_today(self: @ContractState, token: ContractAddress) -> u256 {
            let daily = self.token_daily.entry(token).read();
            if self.paused.read()
                || self.session_key.read() == 0
                || get_block_timestamp() >= self.session_expiry.read()
                || self.token_per_tx.entry(token).read().is_zero() {
                return 0;
            }
            let spent = Self::get_token_spent_today(self, token);
            if spent >= daily {
                0
            } else {
                daily - spent
            }
        }
        fn get_fee_limits(self: @ContractState) -> (u128, u128) {
            (self.fee_per_tx.read(), self.fee_daily.read())
        }
        fn get_fee_spent_today(self: @ContractState) -> u128 {
            if self.fee_day.read() == get_block_timestamp() / DAY {
                self.fee_spent.read()
            } else {
                0
            }
        }
        fn get_delay(self: @ContractState) -> u64 {
            self.delay.read()
        }
        fn get_queued(self: @ContractState, id: u64) -> QueuedCall {
            assert(id < self.queued_len.read(), Errors::NO_SUCH_QUEUED);
            self.queued.entry(id).read()
        }
        fn queued_count(self: @ContractState) -> u64 {
            self.queued_len.read()
        }

        // ---- power-removing

        fn pause(ref self: ContractState) {
            let caller = get_caller_address();
            let guardian = self.guardian.read();
            let allowed = caller == self.owner.read()
                || caller == get_contract_address()
                || (guardian.is_non_zero() && caller == guardian);
            assert(allowed, Errors::NOT_AUTHORIZED);
            self.paused.write(true);
            self.emit(Paused { by: caller });
        }

        fn revoke_session(ref self: ContractState) {
            self._assert_owner_or_self();
            let key = self.session_key.read();
            self.session_key.write(0);
            self.session_expiry.write(0);
            self.emit(SessionRevoked { public_key: key, by: get_caller_address() });
        }

        fn remove_recipient(ref self: ContractState, recipient: ContractAddress) {
            self._assert_owner_or_self();
            self._set_recipient(recipient, false);
        }

        fn lower_token_limits(
            ref self: ContractState, token: ContractAddress, per_tx: u256, daily: u256,
        ) {
            self._assert_owner_self_or_guardian();
            assert(token.is_non_zero(), Errors::ZERO_ADDRESS);
            let old_per_tx = self.token_per_tx.entry(token).read();
            let old_daily = self.token_daily.entry(token).read();
            assert(per_tx <= old_per_tx && daily <= old_daily, Errors::NOT_LOWER);
            assert(per_tx != old_per_tx || daily != old_daily, Errors::NOT_LOWER);
            self._set_token_limits(token, per_tx, daily);
        }

        fn lower_fee_limits(ref self: ContractState, per_tx: u128, daily: u128) {
            self._assert_owner_self_or_guardian();
            let old_per_tx = self.fee_per_tx.read();
            let old_daily = self.fee_daily.read();
            assert(per_tx <= old_per_tx && daily <= old_daily, Errors::NOT_LOWER);
            assert(per_tx != old_per_tx || daily != old_daily, Errors::NOT_LOWER);
            self._set_fee_limits(per_tx, daily);
        }

        // ---- power-adding

        fn set_session(ref self: ContractState, public_key: felt252, expiry: u64) {
            self._assert_owner_timelocked();
            self._set_session(public_key, expiry);
        }

        fn add_recipient(ref self: ContractState, recipient: ContractAddress) {
            self._assert_owner_timelocked();
            self._set_recipient(recipient, true);
        }

        fn set_token_limits(
            ref self: ContractState, token: ContractAddress, per_tx: u256, daily: u256,
        ) {
            self._assert_owner_timelocked();
            assert(token.is_non_zero(), Errors::ZERO_ADDRESS);
            self._set_token_limits(token, per_tx, daily);
        }

        fn set_fee_limits(ref self: ContractState, per_tx: u128, daily: u128) {
            self._assert_owner_timelocked();
            self._set_fee_limits(per_tx, daily);
        }

        fn unpause(ref self: ContractState) {
            // Otherwise a stolen owner key could undo the guardian's freeze at once.
            self._assert_owner_timelocked();
            self.paused.write(false);
            self.emit(Unpaused { by: get_caller_address() });
        }

        fn set_guardian(ref self: ContractState, guardian: ContractAddress) {
            // Otherwise a stolen owner key could remove the guardian, then act.
            self._assert_owner_timelocked();
            self.guardian.write(guardian);
            self.emit(GuardianSet { guardian });
        }

        fn set_delay(ref self: ContractState, delay: u64) {
            assert(delay <= MAX_DELAY, Errors::DELAY_TOO_LONG);
            if delay >= self.delay.read() {
                self._assert_owner_or_self();
            } else {
                self._assert_owner_timelocked();
            }
            self.delay.write(delay);
            self.emit(DelaySet { delay });
        }

        fn owner_call(
            ref self: ContractState,
            to: ContractAddress,
            selector: felt252,
            calldata: Array<felt252>,
        ) -> Span<felt252> {
            self._assert_owner_timelocked();
            assert(to.is_non_zero(), Errors::ZERO_ADDRESS);
            let ret = call_contract_syscall(to, selector, calldata.span()).unwrap_syscall();
            self.emit(OwnerCalled { to, selector });
            ret
        }

        fn transfer_ownership(ref self: ContractState, new_owner: ContractAddress) {
            self._assert_owner_timelocked();
            assert(new_owner.is_non_zero(), Errors::ZERO_ADDRESS);
            assert(new_owner != get_contract_address(), Errors::BAD_SETUP);
            let previous_owner = self.owner.read();
            self.owner.write(new_owner);
            self.emit(OwnershipTransferred { previous_owner, new_owner });
        }

        // ---- owner timelock

        fn queue_call(
            ref self: ContractState, selector: felt252, calldata: Array<felt252>, slow: bool,
        ) -> u64 {
            assert(get_caller_address() == self.owner.read(), Errors::NOT_OWNER);
            let now = get_block_timestamp();
            let delay = self.delay.read();
            let eta = now + if slow {
                delay * SLOW_FACTOR
            } else {
                delay
            };
            let id = self.queued_len.read();
            let hash = call_hash(selector, calldata.span());
            self
                .queued
                .entry(id)
                .write(
                    QueuedCall {
                        hash, eta, queued_at: now, slow, executed: false, cancelled: false,
                    },
                );
            self.queued_len.write(id + 1);
            self.emit(CallQueued { id, selector, calldata: calldata.span(), eta, slow });
            id
        }

        fn execute_queued(
            ref self: ContractState, id: u64, selector: felt252, calldata: Array<felt252>,
        ) -> Span<felt252> {
            assert(get_caller_address() == self.owner.read(), Errors::NOT_OWNER);
            assert(id < self.queued_len.read(), Errors::NO_SUCH_QUEUED);
            let mut q = self.queued.entry(id).read();
            assert(!q.executed && !q.cancelled, Errors::ALREADY_DONE);
            assert(call_hash(selector, calldata.span()) == q.hash, Errors::DATA_MISMATCH);
            // A delay raised after queueing applies too: run at the later of eta and queued_at +
            // current delay.
            let delay = self.delay.read();
            let mut eta = q.queued_at + if q.slow {
                delay * SLOW_FACTOR
            } else {
                delay
            };
            if eta < q.eta {
                eta = q.eta;
            }
            assert(get_block_timestamp() >= eta, Errors::NOT_READY);
            q.executed = true;
            self.queued.entry(id).write(q);
            let ret = call_contract_syscall(get_contract_address(), selector, calldata.span())
                .unwrap_syscall();
            self.emit(QueuedExecuted { id });
            ret
        }

        fn cancel_queued(ref self: ContractState, id: u64) {
            assert(id < self.queued_len.read(), Errors::NO_SUCH_QUEUED);
            let mut q = self.queued.entry(id).read();
            assert(!q.executed && !q.cancelled, Errors::ALREADY_DONE);
            let caller = get_caller_address();
            let guardian = self.guardian.read();
            let by_guardian = guardian.is_non_zero() && caller == guardian;
            // With a guardian, the owner cannot cancel: a stolen owner key could cancel the real
            // owner's rescue.
            let by_owner_without_guardian = guardian.is_zero() && caller == self.owner.read();
            assert(by_guardian || by_owner_without_guardian, Errors::NOT_AUTHORIZED);
            assert(!q.slow, Errors::CANNOT_CANCEL);
            q.cancelled = true;
            self.queued.entry(id).write(q);
            self.emit(QueuedCancelled { id, by: caller });
        }
    }

    fn call_hash(selector: felt252, calldata: Span<felt252>) -> felt252 {
        let mut data = array![selector, calldata.len().into()];
        for x in calldata {
            data.append(*x);
        }
        poseidon_hash_span(data.span())
    }

    /// The most a v3 transaction can pay: every resource's max amount x max price, plus the tip on
    /// L2 gas.
    pub fn max_fee(tx: @TxInfo) -> u256 {
        let mut total: u256 = 0;
        let mut l2_gas: u64 = 0;
        for b in *tx.resource_bounds {
            let amount: u256 = (*b.max_amount).into();
            let price: u256 = (*b.max_price_per_unit).into();
            total += amount * price;
            if *b.resource == 'L2_GAS' {
                l2_gas = *b.max_amount;
            }
        }
        let tip: u256 = (*tx.tip).into();
        total + tip * l2_gas.into()
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        /// Power-adding: directly by the owner only while the delay is 0; otherwise only from the
        /// queue (this account calling itself after the delay).
        fn _assert_owner_timelocked(self: @ContractState) {
            let caller = get_caller_address();
            if caller == get_contract_address() {
                return;
            }
            assert(caller == self.owner.read(), Errors::NOT_OWNER);
            assert(self.delay.read() == 0, Errors::MUST_QUEUE);
        }

        fn _assert_owner_or_self(self: @ContractState) {
            let caller = get_caller_address();
            assert(
                caller == self.owner.read() || caller == get_contract_address(), Errors::NOT_OWNER,
            );
        }

        fn _assert_owner_self_or_guardian(self: @ContractState) {
            let caller = get_caller_address();
            let guardian = self.guardian.read();
            let allowed = caller == self.owner.read()
                || caller == get_contract_address()
                || (guardian.is_non_zero() && caller == guardian);
            assert(allowed, Errors::NOT_AUTHORIZED);
        }

        fn _set_session(ref self: ContractState, public_key: felt252, expiry: u64) {
            assert(public_key != 0, Errors::BAD_SETUP);
            assert(expiry > get_block_timestamp(), Errors::SESSION_EXPIRED);
            // A session must have fee caps: without them it could pay any fee.
            assert(self.fee_per_tx.read() != 0 && self.fee_daily.read() != 0, Errors::BAD_SETUP);
            self.session_key.write(public_key);
            self.session_expiry.write(expiry);
            self.emit(SessionSet { public_key, expiry });
        }

        fn _set_recipient(ref self: ContractState, recipient: ContractAddress, allowed: bool) {
            assert(recipient.is_non_zero(), Errors::ZERO_ADDRESS);
            self.recipients.entry(recipient).write(allowed);
            self.emit(RecipientSet { recipient, allowed });
        }

        /// (0, 0) disallows the token; otherwise both > 0 and per_tx <= daily.
        fn _set_token_limits(
            ref self: ContractState, token: ContractAddress, per_tx: u256, daily: u256,
        ) {
            assert(per_tx.is_zero() == daily.is_zero(), Errors::BAD_SETUP);
            assert(per_tx <= daily, Errors::BAD_SETUP);
            self.token_per_tx.entry(token).write(per_tx);
            self.token_daily.entry(token).write(daily);
            self.emit(TokenLimitsSet { token, per_tx, daily, by: get_caller_address() });
        }

        /// (0, 0) stops session transactions (no fee may be paid); otherwise both > 0 and per_tx <=
        /// daily.
        fn _set_fee_limits(ref self: ContractState, per_tx: u128, daily: u128) {
            assert((per_tx == 0) == (daily == 0), Errors::BAD_SETUP);
            assert(per_tx <= daily, Errors::BAD_SETUP);
            self.fee_per_tx.write(per_tx);
            self.fee_daily.write(daily);
            self.emit(FeeLimitsSet { per_tx, daily, by: get_caller_address() });
        }

        /// Every rule of a session-key transaction that needs no counter: run in `__validate__`
        /// (block time rounded down to the hour there) and again in `__execute__` (exact time).
        fn _check_session_tx(self: @ContractState, tx: @TxInfo, calls: Span<Call>) {
            let version = *tx.version;
            assert(version == TX_V3 || version == QUERY_OFFSET + TX_V3, Errors::BAD_TX_VERSION);
            assert((*tx.paymaster_data).len() == 0, Errors::PAYMASTER);
            assert((*tx.account_deployment_data).len() == 0, Errors::DEPLOY_DATA);

            let key = self.session_key.read();
            assert(key != 0, Errors::NO_SESSION);
            assert(*(*tx.signature).at(0) == key, Errors::BAD_SIG);
            assert(get_block_timestamp() < self.session_expiry.read(), Errors::SESSION_EXPIRED);
            assert(!self.paused.read(), Errors::PAUSED);

            assert(calls.len() != 0, Errors::NO_CALLS);
            assert(calls.len() <= MAX_SESSION_CALLS, Errors::TOO_MANY_CALLS);
            let this = get_contract_address();
            for call in calls {
                let Call { to, selector, calldata } = *call;
                if to == this {
                    let safe = selector == selector!("pause")
                        || selector == selector!("revoke_session")
                        || selector == selector!("lower_token_limits")
                        || selector == selector!("lower_fee_limits");
                    assert(safe, Errors::CALL_NOT_ALLOWED);
                } else {
                    assert(selector == TRANSFER_SELECTOR, Errors::CALL_NOT_ALLOWED);
                    let (_, amount) = self._transfer_args(to, calldata);
                    assert(amount <= self.token_per_tx.entry(to).read(), Errors::PER_TX_LIMIT);
                }
            }
        }

        /// The recipient and amount of an ERC-20 `transfer` to an allowed token and an allowed
        /// recipient.
        fn _transfer_args(
            self: @ContractState, token: ContractAddress, calldata: Span<felt252>,
        ) -> (ContractAddress, u256) {
            assert(self.token_per_tx.entry(token).read().is_non_zero(), Errors::TOKEN_NOT_ALLOWED);
            assert(calldata.len() == 3, Errors::BAD_TRANSFER_DATA);
            let recipient: ContractAddress = (*calldata.at(0))
                .try_into()
                .expect(Errors::BAD_TRANSFER_DATA);
            let low: u128 = (*calldata.at(1)).try_into().expect(Errors::BAD_TRANSFER_DATA);
            let high: u128 = (*calldata.at(2)).try_into().expect(Errors::BAD_TRANSFER_DATA);
            let amount = u256 { low, high };
            assert(self.recipients.entry(recipient).read(), Errors::RECIPIENT_NOT_ALLOWED);
            assert(amount.is_non_zero(), Errors::ZERO_AMOUNT);
            (recipient, amount)
        }

        /// Count `amount` against the token's limits for today (UTC day).
        fn _record_spend(ref self: ContractState, token: ContractAddress, amount: u256) {
            assert(amount <= self.token_per_tx.entry(token).read(), Errors::PER_TX_LIMIT);
            let today = get_block_timestamp() / DAY;
            let spent = if self.token_day.entry(token).read() == today {
                self.token_spent.entry(token).read()
            } else {
                0
            };
            let would_spend = spent + amount;
            assert(would_spend <= self.token_daily.entry(token).read(), Errors::DAILY_LIMIT);
            self.token_day.entry(token).write(today);
            self.token_spent.entry(token).write(would_spend);
        }

        /// Count the transaction's fee bound against the caps (in `__validate__`: kept even if
        /// execution reverts).
        fn _charge_fee(ref self: ContractState, tx: @TxInfo) {
            let fee = max_fee(tx);
            let per_tx: u256 = self.fee_per_tx.read().into();
            assert(fee <= per_tx, Errors::FEE_PER_TX);
            let today = get_block_timestamp() / DAY;
            let spent: u256 = if self.fee_day.read() == today {
                self.fee_spent.read().into()
            } else {
                0
            };
            let would_spend = spent + fee;
            let daily: u256 = self.fee_daily.read().into();
            assert(would_spend <= daily, Errors::FEE_DAILY);
            self.fee_day.write(today);
            // Safe: would_spend <= daily, a u128.
            self.fee_spent.write(would_spend.try_into().unwrap());
        }
    }
}
