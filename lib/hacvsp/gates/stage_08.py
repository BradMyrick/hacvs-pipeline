"""Stage 8 gate: the access-control matrix and the tests that enforce it.

The matrix (tools/access-matrix) lists every public and external function of
the protocol with the roles allowed on it. This gate requires that:
  * every state-changing row has a test of its own name that ran and passed;
  * every access test passed, at least one ran, and none was skipped;
  * no function authorizes by tx.origin.

PUBLIC state-changing rows are not a failure. They are reported, because Stage
13 makes the auditor ratify each one.
"""
from __future__ import annotations

from .. import evidence as ev
from .. import forge
from ..gatecore import Collector
from ..pipetools import load

MATRIX = "ACCESS_CONTROL_MATRIX.json"
RESULTS = "access-control-results.ndjson"
REQUIRED = (MATRIX, "ACCESS_CONTROL_MATRIX.md", RESULTS)
ROW_KEYS = ("contract", "function", "function_signature", "allowed_roles", "state_changing")


def _has(row, key) -> bool:
    """Whether a row carries one required key, well typed."""
    if key == "allowed_roles":
        return isinstance(row.get(key), list) and bool(row[key])
    if key == "state_changing":
        return isinstance(row.get(key), bool)
    return isinstance(row.get(key), str) and bool(row[key])


def _well_formed(row: dict) -> bool:
    return all(_has(row, key) for key in ROW_KEYS)


def _matrix(c: Collector) -> list[dict]:
    matrix = c.json(MATRIX)
    if matrix is None or not c.is_dict("matrix.shape", matrix):
        return []
    raw = matrix.get("rows")
    if not c.is_list("matrix.rows", raw):
        return []
    rows = [r for r in raw if isinstance(r, dict) and _well_formed(r)]
    broken = [f"row[{i}]"
              + (f" {r.get('contract')}.{r.get('function')}" if isinstance(r, dict) else "")
              + " misses " + ", ".join(k for k in ROW_KEYS
                                        if not isinstance(r, dict) or not _has(r, k))
              for i, r in enumerate(raw) if not (isinstance(r, dict) and _well_formed(r))]
    c.add("matrix.rows_well_formed", not broken,
          "; ".join(broken[:3]))
    c.add("matrix.nonempty", bool(rows),
          "empty access matrix: no public or external entry point was found")
    by_origin = [f"{r['contract']}.{r['function']}" for r in rows if r.get("uses_tx_origin")]
    c.add("access.no_tx_origin", not by_origin,
          f"{len(by_origin)} function(s) authorize by tx.origin: " + ", ".join(by_origin[:4]))
    public = [r for r in rows if r["state_changing"] and r["allowed_roles"] == ["PUBLIC"]]
    c.note("public_state_changing_rows", len(public))
    c.note("public_rows_for_ratification",
           [f"{r['contract']}.{r['function_signature']}" for r in public[:20]])
    return rows


def evaluate(c: Collector, run: ev.Run) -> None:
    for rel in REQUIRED:
        c.artifact(rel)
    row_test_name = load("access-matrix").row_test_name
    rows = _matrix(c)
    tests = c.parse("access.results", lambda: forge.parse_results(c.text(RESULTS), RESULTS))
    if tests is None:
        return
    c.add("access.tests", *forge.suite_ok(tests, "access-control"))
    c.note("access_tests", len(tests))
    passed = {t["test"] for t in tests if t.get("status") == forge.SUCCESS}
    uncovered = [f"{r['contract']}.{r['function']}" for r in rows
                 if r["state_changing"]
                 and row_test_name(r["contract"], r["function"]) not in passed]
    c.add("matrix.enforced", bool(rows) and not uncovered,
          f"{len(uncovered)} state-changing row(s) have no test that ran and passed: "
          + "; ".join(uncovered[:4]))
