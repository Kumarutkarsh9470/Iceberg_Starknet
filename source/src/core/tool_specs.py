"""Planner tool names and arguments for the wallet's token tools. Pure data: the executor and planner import this
file, so it must not import anything from the iceberg packages."""

CONTRACT_ACTIONS = frozenset({"prepare_send_token"})   # calls the session key prepares on a token contract
# Read-only network fee estimates (nothing is prepared): one per request, never next to a write.
FEE_TOOLS = frozenset({"estimate_transfer_fee", "estimate_token_transfer_fee"})
ASSET_TOOL_ARGS = {
    "get_token_balance": ("asset",),
    "prepare_send_token": ("asset", "to", "amount"),
    "estimate_token_transfer_fee": ("asset", "to", "amount"),
}
