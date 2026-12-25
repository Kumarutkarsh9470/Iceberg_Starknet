"""tests/benchmarks/_repro.git_meta: a benchmark result says whether its checkout had uncommitted changes."""
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parents[2] / "benchmarks"
sys.path.insert(0, str(BENCH))

import _repro  # noqa: E402


def test_the_watched_paths_exist():
    """Paths that do not exist make `git status -- <paths>` report nothing, so git_dirty could never be true."""
    for path in _repro.DIRTY_PATHS:
        assert (_repro.ROOT / path).is_dir(), path


def test_a_changed_source_file_marks_the_result_dirty(monkeypatch):
    seen = {}

    def fake_git(*args):
        if args[0] == "status":
            seen["args"] = args
            return " M source/src/core/chain.py\n?? scratch.txt"
        return "abc"

    monkeypatch.setattr(_repro, "_git", fake_git)
    meta = _repro.git_meta()
    assert seen["args"][-len(_repro.DIRTY_PATHS):] == _repro.DIRTY_PATHS
    assert meta["git_dirty"] and meta["git_dirty_files"] == ["source/src/core/chain.py"]
