use starknet::ContractAddress;

/// A token the session key may send at deployment, with its limits in the token's own base units.
#[derive(Drop, Serde, Copy)]
pub struct TokenInit {
    pub token: ContractAddress,
    pub per_tx: u256,
    pub daily: u256,
}

/// A power-adding owner action waiting for the delay (see `queue_call`).
#[derive(Drop, Serde, Copy, PartialEq, Debug, starknet::Store)]
pub struct QueuedCall {
    /// poseidon(selector, calldata length, calldata...) of the call to this account.
    pub hash: felt252,
    /// Earliest time it may run, fixed when it was queued.
    pub eta: u64,
    /// When it was queued: a delay raised later applies to it as well.
    pub queued_at: u64,
    /// Slow path: SLOW_FACTOR x delay, and nobody can cancel it.
    pub slow: bool,
    pub executed: bool,
    pub cancelled: bool,
}

#[starknet::interface]
pub trait IIcebergAccount<TState> {
    // ---- views
    fn get_owner(self: @TState) -> ContractAddress;
    fn get_guardian(self: @TState) -> ContractAddress;
    /// (session public key, expiry). Key 0 = no session.
    fn get_session(self: @TState) -> (felt252, u64);
    fn is_paused(self: @TState) -> bool;
    fn is_allowed_recipient(self: @TState, recipient: ContractAddress) -> bool;
    /// (per-transaction limit, daily limit) in the token's base units. (0, 0) = not allowed.
    fn get_token_limits(self: @TState, token: ContractAddress) -> (u256, u256);
    /// What the session key has sent of `token` today (UTC day).
    fn get_token_spent_today(self: @TState, token: ContractAddress) -> u256;
    /// What the session key may still send of `token` today (0 if paused, no session, expired or
    /// not allowed).
    fn token_remaining_today(self: @TState, token: ContractAddress) -> u256;
    /// (per-transaction, daily) cap on the fee bound of session-key transactions, in fri (STRK base
    /// units).
    fn get_fee_limits(self: @TState) -> (u128, u128);
    fn get_fee_spent_today(self: @TState) -> u128;
    fn get_delay(self: @TState) -> u64;
    fn get_queued(self: @TState, id: u64) -> QueuedCall;
    fn queued_count(self: @TState) -> u64;

    // ---- power-removing: instant
    /// Freeze: the session key can no longer send. Owner, guardian, or the session key (through a
    /// call to this account in its own transaction).
    fn pause(ref self: TState);
    /// Owner, or the session key revoking itself.
    fn revoke_session(ref self: TState);
    fn remove_recipient(ref self: TState, recipient: ContractAddress);
    /// Lower a token's limits (both at most the current ones; (0, 0) disallows it). Owner, guardian
    /// or session.
    fn lower_token_limits(ref self: TState, token: ContractAddress, per_tx: u256, daily: u256);
    /// Lower the fee caps (both at most the current ones). Owner, guardian or session.
    fn lower_fee_limits(ref self: TState, per_tx: u128, daily: u128);

    // ---- power-adding: directly by the owner only while the delay is 0, otherwise through the
    // queue
    fn set_session(ref self: TState, public_key: felt252, expiry: u64);
    fn add_recipient(ref self: TState, recipient: ContractAddress);
    fn set_token_limits(ref self: TState, token: ContractAddress, per_tx: u256, daily: u256);
    fn set_fee_limits(ref self: TState, per_tx: u128, daily: u128);
    fn unpause(ref self: TState);
    /// Set, or clear with 0, the guardian: it can only freeze, lower limits and cancel queued
    /// actions.
    fn set_guardian(ref self: TState, guardian: ContractAddress);
    /// Longer: instant. Shorter: power-adding.
    fn set_delay(ref self: TState, delay: u64);
    /// Any call from this account (move funds, rescue a token nobody allowed).
    fn owner_call(
        ref self: TState, to: ContractAddress, selector: felt252, calldata: Array<felt252>,
    ) -> Span<felt252>;
    fn transfer_ownership(ref self: TState, new_owner: ContractAddress);

    // ---- owner timelock
    /// Queue a call to this account. Owner only. Returns its id.
    fn queue_call(ref self: TState, selector: felt252, calldata: Array<felt252>, slow: bool) -> u64;
    /// Run a queued call once its delay has passed. Owner only.
    fn execute_queued(
        ref self: TState, id: u64, selector: felt252, calldata: Array<felt252>,
    ) -> Span<felt252>;
    /// The guardian cancels normal-speed calls; the owner may cancel only when there is no
    /// guardian.
    fn cancel_queued(ref self: TState, id: u64);
}
