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


def parse_results_full(raw: str, name: str = "test results") -> list[dict]:
    """One record per test, with everything a gate may need: file, contract,
    test, status, kind (Unit, Fuzz, Invariant), and for an invariant test its
    campaign numbers: runs, calls, reverts and `metrics`, the calls, reverts and
    discards per handler.

    `test` is the name forge gives it. A test without arguments forge names
    `test_increment()`; the record holds `test_increment`. One with arguments it
    names `test_fuzz_double(uint256)`, and the record holds that, parentheses
    and all: until 2026-12-14 the reader cut the closing one off every such
    name, which the Stage 7 text then printed.
    An empty object is an empty list, which the caller must treat as nothing run."""
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise EvidenceError(f"{name} is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise EvidenceError(f"{name} is not a JSON object")
    records: list[dict] = []
    for key, info in data.items():
        file, _, contract = str(key).rpartition(":")
        results = info.get("test_results") if isinstance(info, dict) else None
        if not isinstance(results, dict):
            raise EvidenceError(f"{name}: suite {key!r} has no test_results object")
        for test_name, result in results.items():
            if not isinstance(result, dict) or not isinstance(result.get("status"), str):
                raise EvidenceError(f"{name}: suite {key!r}, test {test_name!r} has no status")
            kind, numbers = _kind(result.get("kind"), f"{name}: {contract}.{test_name}")
            records.append({
                "file": file,
                "contract": contract,
                "test": _test_name(test_name),
                "status": result["status"],
                "kind": kind,
                "numbers": numbers,
            })
    return records


def _test_name(test_name) -> str:
    """The name forge gives a test, without the `()` of one that takes no argument."""
    name = str(test_name)
    return name[:-2] if name.endswith("()") else name


def _kind(kind, where: str) -> tuple[str, dict]:
    """forge's own classification of a test: an object with exactly one key,
    Unit, Fuzz or Invariant, whose value holds that kind's numbers."""
    if not isinstance(kind, dict) or len(kind) != 1:
        raise EvidenceError(f"{where}: the test has no kind of one key (Unit, Fuzz, Invariant)")
    (name, numbers), = kind.items()
    return name, numbers if isinstance(numbers, dict) else {}


def invariant_campaign(record: dict, where: str) -> dict:
    """An invariant test's campaign: runs, calls, reverts and per-handler metrics.
    Any number missing is an error, not a zero."""
    numbers = record.get("numbers") or {}
    campaign = {}
    for key in ("runs", "calls", "reverts"):
        value = numbers.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise EvidenceError(f"{where}: the invariant campaign has no {key} count")
        campaign[key] = value
    metrics = numbers.get("metrics")
    if not isinstance(metrics, dict):
        raise EvidenceError(f"{where}: the invariant campaign has no per-handler metrics")
    handlers = {}
    for key, counts in metrics.items():
        if not isinstance(counts, dict) or not all(
                isinstance(counts.get(k), int) for k in ("calls", "reverts", "discards")):
            raise EvidenceError(f"{where}: handler {key!r} has no calls, reverts and discards")
        handlers[key] = {k: counts[k] for k in ("calls", "reverts", "discards")}
    campaign["metrics"] = handlers
    return campaign


def parse_results(raw: str, name: str = "test results") -> list[dict]:
    """The projection gates counted before campaigns existed: file, contract,
    test and status."""
    keep = ("file", "contract", "test", "status")
    return [{k: r[k] for k in keep} for r in parse_results_full(raw, name)]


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
