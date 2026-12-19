

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT.parent / "src"), str(ROOT)]


@pytest.fixture(autouse=True)
def _fresh_answered_questions():
    """Each test is a new conversation: a question id answered in one case does not count as replayed in the next
    (access_layer.clarification_handling.thread.CONSUMED, P0-5). The cases reuse ids on purpose."""
    from access_layer.clarification_handling import thread
    thread.CONSUMED.clear()
    yield
    thread.CONSUMED.clear()


def pytest_configure(config):
    config.addinivalue_line("markers", "fork: needs the local anvil mainnet fork (started automatically if anvil is installed)")
