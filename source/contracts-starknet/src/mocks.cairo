// Test-only contracts. Not part of the deployed account.

/// A plain OpenZeppelin ERC-20 with a public mint, for tests and the local devnet.
#[starknet::contract]
pub mod MockERC20 {
    use openzeppelin::token::erc20::{DefaultConfig, ERC20Component, ERC20HooksEmptyImpl};
    use starknet::ContractAddress;

    component!(path: ERC20Component, storage: erc20, event: ERC20Event);

    #[abi(embed_v0)]
    impl ERC20MixinImpl = ERC20Component::ERC20MixinImpl<ContractState>;
    impl ERC20InternalImpl = ERC20Component::InternalImpl<ContractState>;

    #[storage]
    struct Storage {
        #[substorage(v0)]
        erc20: ERC20Component::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        #[flat]
        ERC20Event: ERC20Component::Event,
    }

    #[constructor]
    fn constructor(ref self: ContractState, name: ByteArray, symbol: ByteArray) {
        self.erc20.initializer(name, symbol);
    }

    #[external(v0)]
    fn mint(ref self: ContractState, to: ContractAddress, amount: u256) {
        self.erc20.mint(to, amount);
    }
}

/// A token whose transfer answers false instead of panicking.
#[starknet::contract]
pub mod FalseToken {
    use starknet::ContractAddress;

    #[storage]
    struct Storage {}

    #[external(v0)]
    fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
        let _ = recipient;
        let _ = amount;
        false
    }
}

/// An owner account stand-in for SNIP-6: accepts exactly one (hash, signature) pair.
#[starknet::contract]
pub mod MockOwnerAccount {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        good_hash: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, good_hash: felt252) {
        self.good_hash.write(good_hash);
    }

    #[external(v0)]
    fn is_valid_signature(
        self: @ContractState, hash: felt252, signature: Array<felt252>,
    ) -> felt252 {
        let _ = signature;
        if hash == self.good_hash.read() {
            starknet::VALIDATED
        } else {
            0
        }
    }
}
