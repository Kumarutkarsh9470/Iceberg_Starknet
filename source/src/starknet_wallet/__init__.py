"""The Starknet wallet path: an IcebergAccount (source/contracts-starknet) driven by a session key.

    calls    the calls a session key may sign, and __execute__ calldata
    tokens   pinned token registry per network (STRK is the native asset)
    rpc      Starknet JSON-RPC client on the shared transport of policy_wallet.rpc
    tx       version 3 invoke: fee bounds, hash, signature, broadcast form
    policy   the signer's own limits (signer_policy.json of a Starknet wallet)
    signer   StarknetSessionSigner: prepare -> approve_and_send, same contract as the Ethereum SessionSigner
    deploy   declare / deploy an IcebergAccount and write a wallet folder (tests, scripted deployments)
    owner    what the OWNER signs in their own wallet: the deployment through the Universal Deployer and the
             owner calls (the admin panel builds them, iceberg_engine/admin_starknet.py)
    profiles Starknet wallets side by side, one active (the admin panel's wallet files)
"""
