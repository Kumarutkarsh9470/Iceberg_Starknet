# TUNABLE PARAMETERS
# (none)

"""Registers the Hypothesis profiles (iceberg_ci / iceberg_deep) before pytest applies --hypothesis-profile, and puts back
what the benchmark harness changed (real_model/harness.py restore()) after each test module, so the test files after
these see the app as it is (their own session folder, the engine's own execute). The framework runner installs the
harness again when a later module uses it.

hypothesis is a dev dependency (requirements-dev.txt). Without it the fuzz gate and the corpora drawn with it are
skipped (pytest.importorskip in those tests) instead of the whole directory failing to collect."""
import sys
from pathlib import Path

import pytest

HF = Path(__file__).resolve().parents[3] / "tests" / "benchmarks" / "hypothesis_fuzz"
if str(HF) not in sys.path:
    sys.path.insert(0, str(HF))

try:
    import hypothesis  # noqa: F401
except ImportError:
    pass
else:
    from profiles import register_profiles  # noqa: E402

    register_profiles()


@pytest.fixture(scope="module", autouse=True)
def _restore_harness():
    yield
    harness = sys.modules.get("harness")      # benchmarks/real_model/harness.py (imported by that name)
    if harness is not None:
        harness.restore()
