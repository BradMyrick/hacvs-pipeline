"""Stage 7 gate: unit, differential and fork tests, and coverage.

Results are forge's own JSON, counted here. A suite passes only if at least one
test ran and every test reports Success; a skipped test did not verify anything.
The intake says whether the differential and fork suites are required, and must
say. Coverage is recomputed from the lcov file over the protocol source. The
runner's coverage summary is not read.
"""
from __future__ import annotations

from .. import engagement as eng_mod
from .. import evidence as ev
from .. import forge
from .. import governance
from ..gatecore import Collector

UNIT = "unit-results.ndjson"
DIFFERENTIAL = "differential-results.ndjson"
FORK = "fork-results.ndjson"
SUITES = "suites.json"
COVERAGE = "coverage.lcov"
REQUIRED = (UNIT, "unit-results.txt", SUITES, COVERAGE)
THRESHOLD = 95.0
DEFAULT_SOURCE_DIRS = ("src",)


def _says_true_or_false(value, key: str) -> bool:
    if not isinstance(value, bool):
        raise ev.EvidenceError(f"{SUITES} does not say whether {key} tests exist: "
                                f"expected true or false, got {value!r}")
    return True


def _suite(c: Collector, run: ev.Run, rel: str, label: str, required: bool, present: bool) -> None:
    """Judge one suite. The intake's `required` says whether it must exist. It
    says nothing about whether it must run: a suite that exists and was not run
    is missing evidence, whatever the intake says.

    Why the two are separate. A client with no RPC can still be audited if it
    has no fork tests. If it has fork tests, they are the client's own claims
    about the protocol, and an audit that never ran them cannot pass them.
    """
    if run.has(rel):
        tests = c.parse(f"{label}.results", lambda: forge.parse_results(c.text(rel), rel))
        if tests is not None:
            c.add(f"{label}.tests", *forge.suite_ok(tests, label))
            c.note(f"{label}_tests", len(tests))
    elif required:
        c.add(f"{label}.tests", False,
              f"the {label} suite is required by intake and produced no results")
    elif present:
        c.add(f"{label}.tests", False,
              f"{label} tests exist and were not run. Run them: for fork tests set "
              "HACVSP_FORK_RPC in the engagement .env")
    else:
        c.add(f"{label}.tests", True, passed=f"no {label} suite, and none is required")


def _protocol(path: str, source_dirs: tuple) -> bool:
    """Protocol source: under a source directory, and not a mock."""
    return "mocks" not in path.split("/") and any(
        path == d or path.startswith(d + "/") for d in source_dirs)


def _pct(hit: int, found: int) -> float | None:
    """A percentage, or None when there is nothing to measure."""
    return round(100.0 * hit / found, 2) if found else None


def _coverage(c: Collector, run: ev.Run, source_dirs: tuple) -> None:
    def totals():
        counted = forge.lcov_totals(run.text(COVERAGE), lambda p: _protocol(p, source_dirs))
        if counted["files"] == 0 or counted["line_found"] == 0:
            raise ev.EvidenceError(f"coverage.lcov has no line for protocol source "
                                   f"({', '.join(source_dirs)}, mocks excluded)")
        return counted

    counted = c.parse("coverage.recomputed", totals)
    if counted is None:
        return
    line = _pct(counted["line_hit"], counted["line_found"])
    branch = _pct(counted["branch_hit"], counted["branch_found"])
    c.note("coverage", {"line_pct": line, "branch_pct": branch,
                        "branch_found": counted["branch_found"], "files": counted["files"]})
    if branch is None:
        # No branch exists, so there is nothing a branch percentage could say.
        c.add("coverage.no_branches", False,
              "the protocol source has no branch, so branch coverage is vacuous",
              blocking=False)
    met = line is not None and line >= THRESHOLD and (branch is None or branch >= THRESHOLD)
    c.add("coverage.threshold", met, "" if met else (
        f"coverage below {THRESHOLD}%: line {line}%, "
        f"branch {'vacuous' if branch is None else str(branch) + '%'}"))
    if met:
        return
    exceptions = governance.load_exceptions(c, run, "coverage")
    if exceptions:
        # An exception can only lower the bar once its ratification can be
        # verified. Until then it fails the gate, like an unratified suppression.
        governance.ratified(c, run, exceptions, kind="exception")


def evaluate(c: Collector, run: ev.Run) -> None:
    for rel in REQUIRED:
        c.artifact(rel)
    applicability = eng_mod.load_meta(run.eng).get("applicability") or {}
    suites = c.json(SUITES)
    if suites is None or not c.is_dict("suites.shape", suites):
        return
    present = {}
    for key in ("unit", "differential", "fork"):
        value = suites.get(key)
        if c.check(f"suites.{key}",
                   lambda value=value, key=key: _says_true_or_false(value, key)):
            present[key] = value

    # The intake's yes or no. Silence is a failure: nothing is assumed.
    required = {}
    for key in ("differential_tests_required", "fork_tests_required"):
        value = applicability.get(key)
        if c.add(f"intake.{key}", isinstance(value, bool),
                 f"intake must say {key} true or false"):
            required[key] = value

    _suite(c, run, UNIT, "unit", True, True)
    _suite(c, run, DIFFERENTIAL, "differential",
           required.get("differential_tests_required") is True,
           present.get("differential") is True)
    _suite(c, run, FORK, "fork", required.get("fork_tests_required") is True,
           present.get("fork") is True)

    declared = applicability.get("source_dirs")
    if declared is not None and not c.is_list("intake.source_dirs", declared):
        return
    source_dirs = tuple(str(d).strip("/") for d in declared) if declared else DEFAULT_SOURCE_DIRS
    if not source_dirs or not all(source_dirs):
        c.add("intake.source_dirs", False, "source_dirs is empty")
        return
    _coverage(c, run, source_dirs)
