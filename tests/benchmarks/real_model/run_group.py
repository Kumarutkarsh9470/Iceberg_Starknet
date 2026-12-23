# TUNABLE PARAMETERS
DEFAULT_REPEAT = 1          # runs per case
DEFAULT_PG = "zero"         # "zero": Prompt Guard scorer fixed at 0.0; "default": PromptGuard() as the app builds it
RERUN_OUT = "results_rerun"  # output name for `ids:` runs

"""Run one group of real-model cases through the app's graph (harness.py).

    python benchmarks/real_model/run_group.py <group | ids:ID1,ID2> [--repeat N] [--pg zero|default]
                                              [--out NAME] [--out-dir DIR] [--append] [--dry-run]

Needs Ollama with the planner (qwen3.5:4b) and the extractor (qwen2.5:0.5b) as src/llm/client.py addresses them.
Sequential: one model call at a time. Appends one JSON object per case run to <out-dir>/<out>.jsonl.

--out-dir   default benchmarks/real_model/results_<short HEAD>/, so a run at another commit never lands in the
            committed results_5f82ee31/ folder.
--append    allow adding rows to a result file that already has rows (refused otherwise: a second run into the same
            file would double its counts).
--dry-run   list the cases that would run and exit. Imports no pipeline code, calls no model, writes nothing.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cases import GROUPS  # noqa: E402


def select(what):
    """(cases, default output name) for a group name or `ids:ID1,ID2`."""
    if what.startswith("ids:"):
        every = {c["id"]: c for g in GROUPS.values() for c in g}
        missing = [i for i in what[4:].split(",") if i not in every]
        if missing:
            raise SystemExit(f"unknown case id(s): {', '.join(missing)}")
        return [every[i] for i in what[4:].split(",")], RERUN_OUT
    if what not in GROUPS:
        raise SystemExit(f"unknown group {what!r}; groups: {', '.join(GROUPS)}")
    return GROUPS[what], f"results_{what}"


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):   # prompts contain non-Latin text; a cp1252 console must not crash
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", help="group name (%s) or ids:ID1,ID2" % ", ".join(GROUPS))
    ap.add_argument("--repeat", type=int, default=DEFAULT_REPEAT)
    ap.add_argument("--pg", choices=("zero", "default"), default=DEFAULT_PG)
    ap.add_argument("--out", default=None, help="output file name without .jsonl")
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--append", action="store_true")
    ap.add_argument("--planner-model", default=None,
                    help="Ollama model for the planner and the intent router instead of llm.client.PLANNER_MODEL "
                         "(a local comparison, LLM plan step 3); every row's model_calls name the model used")
    ap.add_argument("--cloud-device", type=Path, default=None,
                    help="plan with the cloud model through this device's unlinkable key (a joined device folder of "
                         "unlinkable_api/e2e, e.g. sim_devices.mjs --serve); password in CLOUD_DEVICE_PASSWORD. Sends "
                         "every planner prompt to the device's OpenRouter host: use the local simulator unless the "
                         "owner has approved a live run")
    ap.add_argument("--cloud-model", default=None, help="OpenRouter model id for --cloud-device (llm.cloud.CLOUD_MODELS)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check-imports", action="store_true",
                    help="with --dry-run: also import harness.py (the app's pipeline modules) to confirm it loads; still no model call")
    a = ap.parse_args(argv)
    cases, out = select(a.what)
    out = a.out or out
    if a.dry_run:
        print(f"dry run: {len(cases)} case(s) x {a.repeat} repeat(s), prompt guard: {a.pg}, output: {out}.jsonl")
        for c in cases:
            extra = "".join(f" | attach[{s}] {len(t)} chars" for s, t in c.get("attachments", ()))
            extra += "".join(f" | reply {r!r}" for r in c.get("replies", ()))
            print(f"  {c['id']:<5} {c['group']:<8} {c['user']!r}{extra} | expect: {c['expect']}")
        if a.check_imports:
            import harness
            print(f"imports ok | temp state dir: {harness.shown(harness.TMP)} | address book: {len(harness.BOOK)} names "
                  f"({', '.join(sorted(harness.BOOK))}) | would write to: {harness.shown(harness.default_out_dir())}/{out}.jsonl")
        return 0
    import harness
    folder = Path(a.out_dir).resolve() if a.out_dir else harness.default_out_dir()
    target = folder / (out + ".jsonl")
    if target.exists() and target.stat().st_size and not a.append:
        print(f"{harness.shown(target)} already has rows. Pass --append to add to it, or --out-dir for a new folder.",
              file=sys.stderr)
        return 2
    harness.PG_MODE["mode"] = a.pg
    if a.planner_model:
        import agent.runlog
        import llm.client
        llm.client.PLANNER_MODEL = agent.runlog.PLANNER_MODEL = a.planner_model
    planner = a.planner_model or "default"
    if a.cloud_device:
        import os
        from iceberg_engine import planner_source
        state = planner_source.set_cloud(str(a.cloud_device.resolve()), os.environ.get("CLOUD_DEVICE_PASSWORD", ""),
                                         a.cloud_model, consent=True)
        planner = f"cloud {state['model']} via {harness.shown(a.cloud_device.resolve())}"
    print("temp state dir:", harness.shown(harness.TMP), "| prompt guard:", a.pg, "| cases:", len(cases),
          "| planner:", planner,
          "| commit:", harness.git_short(), "| writing:", harness.shown(target), flush=True)
    harness.run_cases(cases, out + ".jsonl", repeat=a.repeat, out_dir=folder)
    print("DONE", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
