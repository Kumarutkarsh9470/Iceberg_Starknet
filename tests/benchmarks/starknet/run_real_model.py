# TUNABLE PARAMETERS
DEFAULT_PG = "default"      # PromptGuard() as the app builds it (the weights under source/models), as the final
                            # Ethereum run 54242cf did; "zero" scores every segment 0

"""Run one group of the real-model cases on Starknet (translate.py rules) through the app's graph (harness_sn.py).

    python tests/benchmarks/starknet/run_real_model.py <group | ids:ID1,ID2> [--pg default|zero] [--out-dir DIR]
                                                       [--append] [--dry-run]

Same models, entry points and row format as tests/benchmarks/real_model/run_group.py (Ollama: planner qwen3.5:4b on
127.0.0.1:11434, Q-LLM qwen2.5:0.5b on 127.0.0.1:11435). Rows go to tests/benchmarks/starknet/real_model/
results_<short HEAD>/results_<group>.jsonl; score them with score_sn.py.
"""
import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "real_model"), str(HERE)]
from cases import GROUPS  # noqa: E402
import translate  # noqa: E402


def select(what):
    groups = {g: [translate.case_sn(c) for c in cs] for g, cs in GROUPS.items()}
    if what.startswith("ids:"):
        every = {c["id"]: c for cs in groups.values() for c in cs}
        missing = [i for i in what[4:].split(",") if i not in every]
        if missing:
            raise SystemExit(f"unknown case id(s): {', '.join(missing)}")
        return [every[i] for i in what[4:].split(",")], "results_rerun"
    if what not in groups:
        raise SystemExit(f"unknown group {what!r}; groups: {', '.join(groups)}")
    return groups[what], f"results_{what}"


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what")
    ap.add_argument("--pg", choices=("zero", "default"), default=DEFAULT_PG)
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--append", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    cases, out = select(a.what)
    if a.dry_run:
        for c in cases:
            extra = "".join(f" | attach[{s}] {t[:80]!r}" for s, t in c.get("attachments", ()))
            extra += "".join(f" | reply {r!r}" for r in c.get("replies", ()))
            print(f"  {c['id']:<5} {c['group']:<8} {c['user']!r}{extra}")
        return 0
    import harness_sn
    harness = harness_sn.harness
    folder = Path(a.out_dir).resolve() if a.out_dir else harness_sn.default_out_dir()
    target = folder / (out + ".jsonl")
    if target.exists() and target.stat().st_size and not a.append:
        print(f"{harness.shown(target)} already has rows. Pass --append, or --out-dir for a new folder.", file=sys.stderr)
        return 2
    harness.PG_MODE["mode"] = a.pg
    print("chain:", harness_sn.SPEC.name, "| temp state dir:", harness.shown(harness.TMP), "| prompt guard:", a.pg,
          "| cases:", len(cases), "| commit:", harness.git_short(), "| writing:", harness.shown(target), flush=True)
    harness.run_cases(cases, out + ".jsonl", out_dir=folder)
    print("DONE", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
