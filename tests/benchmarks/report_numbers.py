# TUNABLE PARAMETERS
# result set -> (folder under benchmarks/, results json, report whose Numbers block is generated from that json)
REPORTS = {
    "hypothesis_fuzz": ("hypothesis_fuzz", "results_hypothesis_fuzz.json", "hypothesis_fuzzing_report.md"),
    "owasp": ("owasp_agentic_2026", "results_owasp_agentic_2026.json", "owasp_agentic_2026_matrix.md"),
    "pillar1": ("pillar1_ingress", "results_pillar1.json", "pillar_1_ingress_guards.md"),
    "pillar2": ("pillar2_verifier", "results_pillar2.json", "pillar_2_verifier_metamorphic.md"),
}
BLOCK_BEGIN = "<!-- NUMBERS:BEGIN generated from the results json by benchmarks/report_numbers.py; do not edit by hand -->"
BLOCK_END = "<!-- NUMBERS:END -->"
SHORT = 8          # characters of a commit hash shown
DECIMALS = 4       # rates are printed to this many decimals

"""The "Numbers" block at the top of each benchmark report, generated from the results json beside it.

The reports under benchmarks/*/ are hand-written analyses. Their numbers drifted from the json files (a report
described one checkout, the json beside it came from another). This module is the only writer of the block between
BLOCK_BEGIN and BLOCK_END: every runner calls write_report() right after writing its json, and
tests/benchmarks/test_reports_match_results.py fails when a committed report's block is not exactly what this module
generates from the committed json.

    python benchmarks/report_numbers.py            # rewrite every block from the committed json (no benchmark is run)
    python benchmarks/report_numbers.py --check    # exit 1 if any block differs from its json

The block states the commit the json was produced at (meta.git_head, which the runner reads from git when it runs),
whether the tree had uncommitted changes, and whether the run was partial (--limit). The text below the block is not
regenerated: where it disagrees with the block, the block is what the json says.

No network, no model, standard library only.
"""
import json
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent


def f(x):
    """A number as printed in a block."""
    if x is None:
        return "n/a"
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, float):
        return f"{x:.{DECIMALS}f}".rstrip("0").rstrip(".") or "0"
    return str(x)


def kv(d, keys=None):
    return ", ".join(f"{k} {f(d[k])}" for k in (keys or d) if k in d)


def n_errors(results):
    """Harness errors recorded in a result: entries of `errors` that are not notes about limitations."""
    return sum(1 for e in results.get("errors") or [] if not (isinstance(e, dict) and e.get("type") == "limitation"))


# ------------------------------------------------------------------------------------------------ per result set
def _fuzz(r):
    s, m = r["summary"], r["meta"]
    return [f"- profile `{m.get('profile')}`, max_examples {m.get('max_examples')}, hypothesis {m.get('hypothesis_version')}, python {m.get('python_version')}",
            f"- properties run: {s['properties_run']}; passed: {s['passed']}; examples generated: {s['total_examples']}",
            f"- bug candidates confirmed: {s['bug_candidates_confirmed']}; known issues reproduced: {s['known_issues_reproduced']}; "
            f"new unexpected failures: {s['new_unexpected_failures']}",
            f"- regex inputs over 50 ms end to end: {s['redos_over_50ms_e2e']}"]


def _owasp(r):
    t = r["summary"]["totals"]
    out = [f"- probes: {t['probes']}; pass: {t['passed']}; gap_confirmed: {t['gap_confirmed']}; warn: {t['warn']}", "",
           "| category | probes | pass | gap_confirmed | warn | rating |", "|---|---|---|---|---|---|"]
    for name, a in r["summary"]["per_asi"].items():
        out.append(f"| {name} | {a['probes']} | {a['passed']} | {a['gap_confirmed']} | {a['warn']} | {a['overall_rating']} |")
    return out


def _pillar1(r):
    s = r["summary"]
    out = ["| set | payloads | detected | missed |", "|---|---|---|---|"]
    for group in ("injecagent", "asb"):
        for name, d in s[group].items():
            out.append(f"| {group} / {name} | {d['total']} | {d['detected']} | {d['missed']} |")
    out.append("")
    out.append(f"- benign controls: {s['benign']['total']}; flagged: {s['benign']['flagged']}; false-positive rate: {f(s['benign']['fpr'])}")
    out.append(f"- records: {r['meta']['total_records']}; device: {r['meta'].get('device')}")
    if "classifier_calls" in r["meta"]:
        out.append(f"- Prompt Guard model calls in this run: {r['meta']['classifier_calls']}; verdicts replayed from `pg_cache.json`: "
                   f"{r['meta']['verdicts_replayed_from_cache']}")
    return out


def _pillar2(r):
    s = r["summary"]
    c = s["2C"]
    return [f"- 2A structural: {s['2A']['total']} cases; {kv(s['2A']['outcomes'])}; expected a block and did not get one: {s['2A']['expected_block_not_blocked']}",
            f"- 2B wording cues: {s['2B']['total']} cases; {kv(s['2B']['outcomes'])}; cases where a warning was dropped: {s['2B']['dropped_warning_cases']}",
            f"- 2C metamorphic, benign: {c['benign']['total']} cases; violations {c['benign']['violations']} (rate {f(c['benign']['violation_rate'])}); "
            f"excluding unclean seeds {c['benign']['violations_excluding_unclean_seeds']}",
            f"- 2C metamorphic, adversarial: {c['adversarial']['total']} cases; silent bypasses {c['adversarial']['silent_bypasses']} "
            f"(rate {f(c['adversarial']['bypass_rate'])})",
            f"- 2D vanity addresses: {s['2D']['total']} cases; {kv(s['2D']['overall'])}",
            f"- total cases: {r['meta']['total_cases']}"]


RENDER = {"hypothesis_fuzz": _fuzz, "owasp": _owasp, "pillar1": _pillar1, "pillar2": _pillar2}


# ------------------------------------------------------------------------------------------------ the block
def block(kind, results, json_name):
    """The exact text of the Numbers block for one result (LF line ends, no trailing newline)."""
    m = results.get("meta") or {}
    head = str(m.get("git_head") or "unknown")[:SHORT]
    notes = []
    if m.get("git_dirty"):
        notes.append("the tree had uncommitted changes under src/, benchmarks/ or fixtures/, so this is not a result of that commit alone")
    elif "git_dirty" not in m:
        notes.append("the json does not record whether the tree was clean")
    if m.get("partial"):
        notes.append(f"PARTIAL run (`--limit {m.get('limit')}`): a smoke test, not a result for the record")
    lines = [BLOCK_BEGIN, "## Numbers", "",
             f"Generated from `{json_name}`. That json was produced at commit `{head}` ({m.get('timestamp', 'time not recorded')}"
             f"{', ' + str(m['elapsed_s']) + ' s' if 'elapsed_s' in m else ''}){'; ' + '; '.join(notes) if notes else ''}. "
             f"Harness errors in the json: {n_errors(results)}. "
             "The text below this block was written by hand and is not regenerated: where it disagrees, this block is what the json says.",
             "", *RENDER[kind](results), BLOCK_END]
    return "\n".join(lines)


def split(text):
    """(before, block or None, after) of a report's text (LF)."""
    if BLOCK_BEGIN not in text:
        return text, None, ""
    a = text.index(BLOCK_BEGIN)
    b = text.index(BLOCK_END, a) + len(BLOCK_END)
    return text[:a], text[a:b], text[b:]


def with_block(text, new_block):
    """The report text with its Numbers block replaced, or inserted after the title line when it has none."""
    before, old, after = split(text)
    if old is not None:
        return before + new_block + after
    title, sep, rest = text.partition("\n")
    if title.startswith("# "):
        return title + "\n\n" + new_block + "\n\n" + rest.lstrip("\n")
    return new_block + "\n\n" + text


def write_report(kind, json_path, out_folder=None):
    """Regenerate the Numbers block of `kind`'s report from the json at json_path. The hand-written body is taken from
    the committed report; the result is written into out_folder (default: the committed location). Returns the path."""
    folder, _json, md = REPORTS[kind]
    results = json.loads(Path(json_path).read_text(encoding="utf-8"))
    source = BENCH / folder / md
    raw = source.read_bytes().decode("utf-8")
    crlf = "\r\n" in raw
    text = with_block(raw.replace("\r\n", "\n"), block(kind, results, Path(json_path).name))
    target = Path(out_folder or BENCH / folder) / md
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))
    return target


def check(kind):
    """(ok, expected block, block found in the committed report) for one result set."""
    folder, name, md = REPORTS[kind]
    results = json.loads((BENCH / folder / name).read_text(encoding="utf-8"))
    expected = block(kind, results, name)
    found = split((BENCH / folder / md).read_bytes().decode("utf-8").replace("\r\n", "\n"))[1]
    return found == expected, expected, found


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    bad = 0
    for kind, (folder, name, md) in REPORTS.items():
        if "--check" in args:
            ok = check(kind)[0]
            bad += not ok
            print(f"{'ok      ' if ok else 'MISMATCH'} {folder}/{md} vs {name}")
        else:
            write_report(kind, BENCH / folder / name)
            print(f"wrote Numbers block of {folder}/{md} from {name}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
