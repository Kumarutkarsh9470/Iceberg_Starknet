"""The wallet core shared by the Starknet wallet (starknet_wallet): files, keystore, signer bookkeeping, approval flow.

Single process. Signer side (imports no other Iceberg package except approval.models):
    config (file locations, RPC choice), keystore (scrypt + AES-256-GCM session key), rpc (the JSON-RPC transport
    StarknetRpc and the verified reads build on), signer_policy, signer (SignerCore: audit hash chain, daily spend,
    approval window, cancel, freeze, settle hooks, Cedar re-checks), profiles (wallet folders, set up from the Admin
    panel; no CLI), history (payments read back from the audit log), assets (amount text <-> base units)
Agent side: flow (graph nodes: approval interrupt, then the UI calls the signer's approve_and_send with the
password), plans (code-built plans, imports only core), specs (tool names, pure data).

The chain-specific parts (the IcebergAccount, its session signer, its policy file and its wallet class) are in
starknet_wallet.
"""
