"""A test parametrized by wallet mode runs on that mode's chain: its examples hold that chain's addresses and units
(starknet_wallet: Starknet Sepolia)."""
import pytest

from core import chain
from llm.planner import MODE_CHAINS


@pytest.fixture(autouse=True)
def _the_modes_chain(request):
    mode = getattr(request.node, "callspec", None) and request.node.callspec.params.get("mode")
    if mode is None:
        yield
        return
    previous = chain.set_active(MODE_CHAINS[mode])
    yield
    chain.set_active(previous.key)
