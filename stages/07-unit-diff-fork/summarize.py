"""The reviewer's text of the Stage 7 unit suite, written from the JSON forge wrote.

Until 2026-12-14 the runner ran the unit suite a second time, bare and outside
run_tool, for `forge test -vvv --gas-report --summary`. That was a third execution
of the tests (forge coverage is the second: forge 1.9.0 has no `forge test
--coverage`, captured that day), and the only tool call no tools.ndjson recorded.
No gate read the file; the gate reads unit-results.ndjson. So the suite runs once,
and this writes the text from that JSON through the pipeline's own reader of
forge's output (hacvsp.forge). It decides nothing.

Usage: summarize.py RESULTS_NDJSON OUT_TXT
"""
from __future__ import annotations

import sys
from pathlib import Path

from hacvsp import forge

MARK = {"Success": "PASS", "Failure": "FAIL", "Skipped": "SKIP"}


def _number(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def line_of(record: dict) -> str:
    """One test as a line: its mark, its name, and what its kind reports."""
    mark = MARK.get(record["status"], record["status"].upper())
    numbers = record.get("numbers") or {}
    kind = record["kind"]
    if kind == "Unit" and _number(numbers.get("gas")):
        said = f"gas {numbers['gas']}"
    elif kind == "Fuzz" and _number(numbers.get("runs")):
        said = f"fuzz: {numbers['runs']} runs"
        if _number(numbers.get("mean_gas")):
            said += f", mean gas {numbers['mean_gas']}"
    elif kind == "Invariant" and _number(numbers.get("runs")):
        said = f"invariant: {numbers['runs']} runs"
    else:
        said = kind.lower()
    return f"  [{mark}] {record['test']}  ({said})"


def summarize(raw: str) -> str:
    """The text for `raw`, forge's `forge test --json` output. Raises the reader's
    EvidenceError when forge's output cannot be read."""
    records = forge.parse_results_full(raw, "unit-results.ndjson")
    passed = [r for r in records if r["status"] == forge.SUCCESS]
    skipped = [r for r in records if r["status"] == forge.SKIPPED]
    failed = [r for r in records if r["status"] not in (forge.SUCCESS, forge.SKIPPED)]
    out = [
        "Stage 7 unit suite, as forge reported it in unit-results.ndjson.",
        "Written by the runner from that file, which the gate reads. This text is for reading.",
        "",
    ]
    suites: dict[tuple[str, str], list[dict]] = {}
    for record in records:
        suites.setdefault((record["file"], record["contract"]), []).append(record)
    for (file, contract), found in suites.items():
        out.append(f"{file}:{contract}")
        out += [line_of(record) for record in found]
        out.append("")
    out.append(f"Ran {len(records)} test(s): {len(passed)} passed, {len(failed)} failed, "
               f"{len(skipped)} skipped")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: summarize.py RESULTS_NDJSON OUT_TXT", file=sys.stderr)
        return 2
    text = summarize(Path(args[0]).read_text())
    Path(args[1]).write_text(text)
    print(text.splitlines()[-1])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
