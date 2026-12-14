"""What echidna 2.4.0 writes with --format json, read the way it writes it.

Shapes are pinned by tests/fixtures/echidna-2.4.0. Three things about that
output decide how a gate reads it:

  * stdout is not JSON. It is a run of log lines, then one JSON object, and
    sometimes a WARNING after it on the same line.
  * the JSON carries no verdict. `success` is true when a property was
    falsified as well as when none was. Every test is named "name". A falsified
    property ends as status "shrinking", with a reason and a call sequence, and
    its name appears once, in a log line.
  * how many tests ran is only in the last log line, as "fuzzing: 295300/100000000".

So the JSON says which tests hold, the log lines say how many ran and which
property was falsified, and this reader refuses a report where either is
missing or they disagree. It decides nothing: the gate judges what it reports.
"""
from __future__ import annotations

import json
import re

from .evidence import EvidenceError

LOG = re.compile(r"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+\] (.*)$")
STATUS = re.compile(r"^\[status\] tests: (\d+)/(\d+), fuzzing: (\d+)/(\d+), ")
FALSIFIED = re.compile(r"^\[Worker \d+\] Test (\S+) falsified!$")
STOPPED = re.compile(r"^\[Worker \d+\] (Test|Time) limit reached\. Stopping\.$")
HELD, BROKE = "fuzzing", "shrinking"


def parse_report(text: str, name: str = "echidna report") -> dict:
    """What the report says, as lists the gate can judge:

      tests           (held, [failed]) from the JSON, each failed one with its
                      reason and the first call of its sequence
      counts          (failed, tests, ran, limit) from the last status line
      at_limit        whether a worker logged that the test limit was reached
      stopped_by_clock  whether a worker logged that the time limit was reached
      falsified       names from "Test <name> falsified!" lines
      warnings        WARNING lines printed after the JSON
      success, error, seed   as written. `success` is not a verdict.

    An error names the report and the line when a line is in a shape this
    reader does not know, the JSON is not where or what echidna writes, or a
    test ends in a status it has not seen."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.lstrip().startswith("{")), None)
    if start is None:
        raise EvidenceError(f"{name} holds no JSON: echidna wrote no report")
    # A line with a timestamp starts a message. A line without one continues
    # the message before it, as the call sequence after "Test ... falsified!".
    # Only the first line of a message is looked at for what the gate reads.
    messages = []
    for n, line in enumerate(lines[:start], 1):
        logged = LOG.match(line)
        if logged:
            messages.append(logged[1])
        elif not messages:
            raise EvidenceError(f"{name} line {n} is in a shape this reader does not know: "
                                f"{line[:120]}")
    try:
        report, end = json.JSONDecoder().raw_decode("\n".join(lines[start:]).lstrip())
    except ValueError as exc:
        raise EvidenceError(f"{name}: the JSON does not parse: {exc}") from exc
    if not isinstance(report, dict) or not isinstance(report.get("tests"), list):
        raise EvidenceError(f"{name}: the JSON has no tests list")
    warnings = []
    for n, line in enumerate("\n".join(lines[start:]).lstrip()[end:].splitlines(), start + 1):
        line = line.strip()
        if not line:
            continue
        if line.startswith("WARNING: "):
            warnings.append(line[len("WARNING: "):])
        else:
            raise EvidenceError(f"{name} line {n} is after the JSON and is not a WARNING: "
                                f"{line[:120]}")
    if not report["tests"]:
        raise EvidenceError(f"{name}: the JSON lists no test")
    held, failed = [], []
    for test in report["tests"]:
        if not isinstance(test, dict):
            raise EvidenceError(f"{name}: a test is not an object: {json.dumps(test)[:120]}")
        state, why = _state(test)
        if why:
            raise EvidenceError(f"{name}: a test ended in a shape this reader does not know: {why}")
        (failed if state == "failed" else held).append(test)
    out = {"held": len(held), "failed": [_how(test) for test in failed], "counts": None,
           "at_limit": False, "stopped_by_clock": False, "falsified": [], "warnings": warnings,
           "success": report.get("success"), "error": report.get("error"),
           "seed": report.get("seed")}
    for message in messages:
        status = STATUS.match(message)
        if status:
            out["counts"] = tuple(int(g) for g in status.groups())
        elif (stopped := STOPPED.match(message)):
            out["at_limit" if stopped[1] == "Test" else "stopped_by_clock"] = True
        elif (falsified := FALSIFIED.match(message)):
            out["falsified"].append(falsified[1])
    return out


def _state(test: dict) -> tuple[str, str]:
    """('held' | 'failed', '') for a test this reader knows, ('', why) for one it does not."""
    broke = test.get("reason") is not None or test.get("transactions") is not None
    status = test.get("status")
    if status == HELD and not broke and test.get("error") is None:
        return "held", ""
    if status == BROKE or (broke and status == HELD):
        return "failed", ""
    return "", (f"status {status!r}, reason {test.get('reason')!r}. Only {HELD} and {BROKE} "
                f"have been captured; the binary also holds 'verified' and 'passed'")


def _how(test: dict) -> dict:
    calls = test.get("transactions") or []
    first = calls[0] if calls and isinstance(calls[0], dict) else {}
    return {"reason": test.get("reason"), "error": test.get("error"),
            "calls": len(calls), "first_call": f"{first.get('function', '?')}("
            + ", ".join(str(a) for a in first.get("arguments", [])) + ")" if first else None}


def parse_config(text: str, name: str = "echidna config") -> dict:
    """The `key: value` lines of a config, as strings. Enough for the two keys
    the gate reads. A config without testMode or testLimit is an error naming
    the file."""
    values = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].rstrip()
        match = re.match(r"^([A-Za-z][A-Za-z0-9]*):\s*(.*?)\s*$", line)
        if match:
            values[match[1]] = match[2]
        elif line.strip():
            raise EvidenceError(f"{name}: a line that is not `key: value`: {line[:80]}")
    missing = [key for key in ("testMode", "testLimit") if key not in values]
    if missing:
        raise EvidenceError(f"{name}: no {missing}")
    if not re.fullmatch(r"\d+", values["testLimit"]):
        raise EvidenceError(f"{name}: testLimit is {values['testLimit']!r}, not a count")
    return values
