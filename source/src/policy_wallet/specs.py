"""Wallet tool names and arguments for the executor. Pure data: imports nothing.

These tools are NOT in the P-LLM schema. They run only from plans built by code (policy_wallet.plans.policy_plan)
out of the user's own words, and the executor refuses them in any other plan.
"""

# TUNABLE PARAMETERS
PW_TOOL_ARGS = {
    "freeze_wallet": (),
    "get_wallet_limits": (),
}
PW_WRITE_TOOLS = frozenset({"freeze_wallet"})
