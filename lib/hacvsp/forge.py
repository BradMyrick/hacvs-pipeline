"""What Foundry writes, read the way Foundry writes it.

Shapes are pinned by tests/fixtures/forge-1.9.0: real output of Foundry 1.9.0
with solc 0.8.38. Three facts about `forge test --json` decide how a gate reads
it:
  * it is one JSON object, keyed by `file:Contract`, and `test_results` inside
    is an object keyed by test name;
  * a skipped test leaves the exit code at 0;
  * a run in which nothing matches also exits 0, and prints `{}`.

So "the command succeeded" says nothing. A gate counts the tests itself.
"""
from __future__ import annotations

import json
import re

from .evidence import EvidenceError

SUCCESS = "Success"
SKIPPED = "Skipped"


def parse_results(raw: str, name: str = "test results") -> list[dict]:
    """One record per test: file, contract, test (without parentheses), status.
    An empty object is an empty list, which the caller must treat as nothing run.
    `name` is the artifact, so an error names its culprit."""
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise EvidenceError(f"{name} is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise EvidenceError(f"{name} is not a JSON object")
    tests: list[dict] = []
    for key, info in data.items():
        file, _, contract = str(key).rpartition(":")
        results = info.get("test_results") if isinstance(info, dict) else None
        if not isinstance(results, dict):
            raise EvidenceError(f"{name}: suite {key!r} has no test_results object")
        for name, result in results.items():
            tests.append({
                "file": file,
                "contract": contract,
                "test": str(name).rstrip("()"),
                "status": result.get("status") if isinstance(result, dict) else None,
            })
    return tests


def suite_ok(tests: list[dict], label: str) -> tuple[bool, str]:
    """(ok, detail). A suite passes only if at least one test ran and every test
    reports Success. Skipped and Failure are both named."""
    if not tests:
        return False, f"no {label} test ran"
    bad = [t for t in tests if t.get("status") != SUCCESS]
    if not bad:
        return True, ""
    return False, (f"{len(bad)} of {len(tests)} {label} test(s) did not pass: "
                   + "; ".join(f"{t['contract']}.{t['test']}={t['status']}" for t in bad[:4]))


def lcov_totals(raw: str, include) -> dict:
    """Line and branch counts of an lcov report, summed over the records that
    `include(path)` accepts. Each record carries its own LF, LH, BRF and BRH."""
    totals = {"line_found": 0, "line_hit": 0, "branch_found": 0, "branch_hit": 0, "files": 0}
    path, record = None, {}

    def flush():
        if path is not None and include(path):
            for out, key in (("line_found", "LF"), ("line_hit", "LH"),
                             ("branch_found", "BRF"), ("branch_hit", "BRH")):
                totals[out] += record.get(key, 0)
            totals["files"] += 1

    for line in raw.splitlines():
        if line.startswith("SF:"):
            flush()
            path, record = line[3:].strip(), {}
        elif re.match(r"^(LF|LH|BRF|BRH):\d+", line):
            key, value = line.split(":", 1)
            record[key] = int(value)
    flush()
    return totals
