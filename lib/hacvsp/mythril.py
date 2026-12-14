"""What Mythril 0.24.8 writes with -o json, read the way it writes it.

Shapes are pinned by tests/fixtures/mythril-0.24.8. Four things about that report
decide how a gate reads it:

  * It is one JSON object: `success`, `error` and `issues`. Mythril's other JSON format
    (jsonv2) tells more about the run and less about a finding: it has a coverage
    series, and each issue has a bytecode offset where this one has the file and line.
    A suppression needs the file and the line.
  * Mythril exits 1 when the report holds an issue and 0 when it holds none. It also
    exits 0 when it could not run: the report then says `success: false` and carries the
    error. So `issues: []` with exit 0 is a clean contract, a file that does not
    compile, and a Mythril that never started, alike.
  * A clean contract, the same contract with a solver given one millisecond, and the
    same contract stopped at once (`--execution-timeout 0`) write the same 47 bytes.
    This report says nothing about how far the analysis went. The invocation does, so
    the gate reads that beside it.
  * An issue's severity is High, Medium or Low. Its id is `swc-id`, a number without
    its "SWC-" prefix.

A field that is missing, a severity this reader has not captured, or an issue that
cannot be placed in a file and line, is an error naming the report. It decides
nothing: the gate judges what it reports.
"""
from __future__ import annotations

import json
import re

from .evidence import EvidenceError

SEVERITIES = ("High", "Medium", "Low")
SWC = re.compile(r"^\d+$")


def parse_report(text: str, name: str = "mythril report") -> dict:
    """What the report says:

      success   as Mythril wrote it
      error     the message that stopped it, or None
      issues    {id, severity, contract, function, file, line} for each issue

    A report with no JSON, one that is not an object, one without `success`, `error`
    and `issues`, a report that failed with no message, or one with an issue this reader
    cannot place, is an error naming the report."""
    if not text.strip():
        raise EvidenceError(f"{name} is empty: Mythril wrote no report")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise EvidenceError(f"{name} is not JSON: {exc}") from exc
    if not isinstance(data, dict) or any(k not in data for k in ("success", "error", "issues")):
        raise EvidenceError(f"{name} is not a Mythril report with success, error and issues")
    success, error, issues = data["success"], data["error"], data["issues"]
    if not isinstance(success, bool) or not isinstance(issues, list):
        raise EvidenceError(f"{name}: success is {success!r} and issues is {type(issues).__name__}")
    if not success:
        if not isinstance(error, str) or not error.strip():
            raise EvidenceError(f"{name} says success is false and gives no error message")
        return {"success": False, "error": error, "issues": []}
    if error is not None:
        raise EvidenceError(f"{name} says success is true and carries an error: {str(error)[:120]}")
    placed = []
    for n, issue in enumerate(issues, 1):
        where = f"{name} issues[{n}]"
        if not isinstance(issue, dict):
            raise EvidenceError(f"{where} is not an object")
        swc, severity = str(issue.get("swc-id")), issue.get("severity")
        contract, function = issue.get("contract"), issue.get("function")
        file, line = issue.get("filename"), issue.get("lineno")
        if severity not in SEVERITIES:
            raise EvidenceError(f"{where} has severity {severity!r}, one this reader does not know")
        if not SWC.match(swc):
            raise EvidenceError(f"{where} has swc-id {swc!r}")
        for label, value in (("contract", contract), ("function", function), ("filename", file)):
            if not isinstance(value, str) or not value.strip():
                raise EvidenceError(f"{where} has {label} {value!r}")
        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            raise EvidenceError(f"{where} has lineno {line!r}, so it cannot be placed on a line")
        placed.append({"id": f"SWC-{swc}", "severity": severity, "contract": contract,
                       "function": function, "file": file, "line": line})
    return {"success": True, "error": None, "issues": placed}
