// Shared setup for the IcebergAccount tests.
use iceberg_account::interfaces::{IIcebergAccountDispatcher, TokenInit};
use openzeppelin::interfaces::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::signature::KeyPairTrait;
use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
use snforge_std::{
    CheatSpan, ContractClassTrait, DeclareResultTrait, cheat_caller_address, declare,
    start_cheat_account_deployment_data_global, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_paymaster_data_global,
    start_cheat_resource_bounds_global, start_cheat_signature_global, start_cheat_tip_global,
    start_cheat_transaction_hash_global, start_cheat_transaction_version_global,
    stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::{ContractAddress, ResourcesBounds};

pub const SESSION_SECRET: felt252 = 0x5e55;
pub const OTHER_SECRET: felt252 = 0x0bad;
pub const TX_HASH: felt252 = 0xabcdef123456;
/// 1970-01-12 13:46:40 UTC: a day index of 11, not 0.
pub const T0: u64 = 1_000_000;
pub const DAY: u64 = 86400;
pub const EXPIRY: u64 = T0 + 30 * DAY;
pub const PER_TX: u256 = 100;
pub const DAILY: u256 = 250;
pub const FEE_PER_TX: u128 = 1000;
pub const FEE_DAILY: u128 = 2500;
pub const QUERY_V3: felt252 = 0x100000000000000000000000000000003;

pub fn owner() -> ContractAddress {
    'owner'.try_into().unwrap()
}
pub fn guardian() -> ContractAddress {
    'guardian'.try_into().unwrap()
}
pub fn bob() -> ContractAddress {
    'bob'.try_into().unwrap()
}
pub fn eve() -> ContractAddress {
    'eve'.try_into().unwrap()
}
pub fn stranger() -> ContractAddress {
    'stranger'.try_into().unwrap()
}
pub fn zero() -> ContractAddress {
    0.try_into().unwrap()
}

/// The account's entry points that the protocol calls (declared here because they are
/// `#[abi(per_item)]`).
#[starknet::interface]
pub trait IAccountEntry<TState> {
    fn __validate__(ref self: TState, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: TState, calls: Array<Call>) -> Array<Span<felt252>>;
    fn __validate_declare__(self: @TState, class_hash: felt252) -> felt252;
    fn is_valid_signature(self: @TState, hash: felt252, signature: Array<felt252>) -> felt252;
    fn supports_interface(self: @TState, interface_id: felt252) -> bool;
}

#[starknet::interface]
pub trait IMint<TState> {
    fn mint(ref self: TState, to: ContractAddress, amount: u256);
}

#[derive(Drop, Copy)]
pub struct Setup {
    pub account: ContractAddress,
    pub token: ContractAddress,
    pub session_public: felt252,
}

pub fn iceberg(s: Setup) -> IIcebergAccountDispatcher {
    IIcebergAccountDispatcher { contract_address: s.account }
}
pub fn entry(s: Setup) -> IAccountEntryDispatcher {
    IAccountEntryDispatcher { contract_address: s.account }
}
pub fn erc20(token: ContractAddress) -> IERC20Dispatcher {
    IERC20Dispatcher { contract_address: token }
}

pub fn deploy_token() -> ContractAddress {
    let class = declare("MockERC20").unwrap().contract_class();
    let mut args = array![];
    let name: ByteArray = "Mock STRK";
    let symbol: ByteArray = "MSTRK";
    name.serialize(ref args);
    symbol.serialize(ref args);
    let (addr, _) = class.deploy(@args).unwrap();
    addr
}

pub fn constructor_args(
    owner: ContractAddress,
    guardian: ContractAddress,
    session_key: felt252,
    expiry: u64,
    recipients: Array<ContractAddress>,
    tokens: Array<TokenInit>,
    fee_per_tx: u128,
    fee_daily: u128,
) -> Array<felt252> {
    let mut args = array![];
    owner.serialize(ref args);
    guardian.serialize(ref args);
    session_key.serialize(ref args);
    expiry.serialize(ref args);
    recipients.serialize(ref args);
    tokens.serialize(ref args);
    fee_per_tx.serialize(ref args);
    fee_daily.serialize(ref args);
    args
}

/// The standard account: owner, guardian, a session key, Bob allowed, one token (100 per tx, 250 a
/// day), fee caps 1000 / 2500, 10,000 tokens funded. Block time T0.
pub fn setup() -> Setup {
    start_cheat_block_timestamp_global(T0);
    let token = deploy_token();
    let session_public = KeyPairTrait::from_secret_key(SESSION_SECRET).public_key;
    let class = declare("IcebergAccount").unwrap().contract_class();
    let args = constructor_args(
        owner(),
        guardian(),
        session_public,
        EXPIRY,
        array![bob()],
        array![TokenInit { token, per_tx: PER_TX, daily: DAILY }],
        FEE_PER_TX,
        FEE_DAILY,
    );
    let (account, _) = class.deploy(@args).unwrap();
    IMintDispatcher { contract_address: token }.mint(account, 10_000);
    Setup { account, token, session_public }
}

pub fn transfer_call(token: ContractAddress, to: ContractAddress, amount: u256) -> Call {
    Call {
        to: token,
        selector: selector!("transfer"),
        calldata: array![to.into(), amount.low.into(), amount.high.into()].span(),
    }
}

pub fn self_call(account: ContractAddress, selector: felt252, calldata: Array<felt252>) -> Call {
    Call { to: account, selector, calldata: calldata.span() }
}

/// One resource bound: L2 gas `amount` at `price` (the fee bound is amount x price).
pub fn bounds(amount: u64, price: u128) -> Span<ResourcesBounds> {
    array![
        ResourcesBounds { resource: 'L1_GAS', max_amount: 0, max_price_per_unit: 0 },
        ResourcesBounds { resource: 'L2_GAS', max_amount: amount, max_price_per_unit: price },
        ResourcesBounds { resource: 'L1_DATA', max_amount: 0, max_price_per_unit: 0 },
    ]
        .span()
}

/// The protocol calling the account for a v3 transaction signed by `secret` (fee bound 100, no
/// tip).
pub fn session_tx(s: Setup, secret: felt252) {
    let kp = KeyPairTrait::from_secret_key(secret);
    let (r, sig_s) = kp.sign(TX_HASH).unwrap();
    start_cheat_signature_global(array![kp.public_key, r, sig_s].span());
    start_cheat_transaction_hash_global(TX_HASH);
    start_cheat_transaction_version_global(3);
    start_cheat_resource_bounds_global(bounds(100, 1));
    start_cheat_tip_global(0);
    start_cheat_paymaster_data_global(array![].span());
    start_cheat_account_deployment_data_global(array![].span());
}

/// The protocol calling `__execute__` (caller 0) once. Only the next call into the account is
/// cheated, so the account's own calls to itself keep their real caller (the account).
pub fn exec(s: Setup, calls: Array<Call>) -> Array<Span<felt252>> {
    cheat_caller_address(s.account, zero(), CheatSpan::TargetCalls(1));
    entry(s).__execute__(calls)
}

/// Validate then execute, as the protocol does.
pub fn run(s: Setup, calls: Array<Call>) {
    let e = entry(s);
    assert(e.__validate__(calls.clone()) == starknet::VALIDATED, 'not validated');
    exec(s, calls);
}

pub fn as_caller(s: Setup, caller: ContractAddress) {
    start_cheat_caller_address(s.account, caller);
}

/// `caller` for the next call into the account only (its calls to itself keep their real caller).
pub fn once(s: Setup, caller: ContractAddress) {
    cheat_caller_address(s.account, caller, CheatSpan::TargetCalls(1));
}

pub fn end_caller(s: Setup) {
    stop_cheat_caller_address(s.account);
}

pub fn balance(s: Setup, who: ContractAddress) -> u256 {
    erc20(s.token).balance_of(who)
}
