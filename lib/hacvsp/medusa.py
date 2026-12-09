"""What medusa 1.5.1 writes about a campaign, read the way it writes it.

Shapes are pinned by tests/fixtures/medusa-1.5.1. medusa has no JSON report.
A campaign's result is text: each test is announced, and after "Fuzzer stopped,
test results follow below ..." each is given a verdict. The first line can carry
colour codes even with --no-color, and announced tests are interleaved with
progress lines.

This reader refuses any line about a test that is not one of the shapes it
knows, and any status in brackets it does not know, so a status this version
does not have cannot pass unmarked. It decides nothing: it reports what the
text says, and the gate judges that.
"""
from __future__ import annotations

import re

from .evidence import EvidenceError

ANSI = re.compile(r"\x1b\[[0-9;]*m")
KINDS = ("Property", "Assertion", "Optimization")
TEST = re.compile(r"^\[(?P<status>NOT STARTED|PASSED|FAILED)\] "
                  r"(?P<kind>" + "|".join(KINDS) + r") Test: (?P<id>\S+)$")
SHRINKING = re.compile(r"^\[Worker \d+\] Shrinking (?:call sequence for .+ with \d+ call\(s\)"
                       r"|complete after \d+ attempts \(limit: \d+\))$")
STATUS = re.compile(r"^\[([A-Z][A-Z ]*)\]")
STATUSES = ("NOT STARTED", "PASSED", "FAILED")
STOP = "Fuzzer stopped, test results follow below"
AT_LIMIT = "Transaction test limit reached, halting now"
SUMMARY = re.compile(r"^Test summary: (\d+) test\(s\) passed, (\d+) test\(s\) failed$")
PROGRESS = re.compile(r"^fuzz: elapsed:\s+(\d+)s, calls:\s+(\d+)")


def parse_report(text: str, name: str = "medusa report") -> dict:
    """What the report says, as lists the gate can judge:

      announced       every `<Kind> Test: <Contract>.<signature>` medusa started with
      final           (verdict, test) for each line after the stop marker
      failed_anywhere every test with a [FAILED] line, during the run or at the end
      other_failures  [FAILED] lines that are not about a test
      errors          lines that start with "error"
      stopped         whether the stop marker is there
      at_limit        whether the report says the test limit was reached
      summary         (passed, failed) as the last line counts them, or None
      calls, elapsed_s   from the last progress line

    An empty report, a line about a test in an unknown shape, or a status in
    brackets this reader does not know, is an error naming the report and the
    line. Nothing that starts with a status in brackets is skipped."""
    if not ANSI.sub("", text).strip():
        raise EvidenceError(f"{name} is empty: medusa wrote nothing")
    report = {"announced": [], "final": [], "failed_anywhere": [], "errors": [],
              "other_failures": [], "stopped": False, "at_limit": False,
              "summary": None, "calls": None, "elapsed_s": None}
    for n, line in enumerate(ANSI.sub("", text).splitlines(), 1):
        line = line.strip()
        if line.startswith("⇾"):
            line = line[1:].strip()
        if not line:
            continue
        if " Test: " in line:
            test = TEST.match(line)
            if not test and not SHRINKING.match(line):
                raise EvidenceError(
                    f"{name} line {n} is about a test in a shape this reader does not "
                    f"know: {line[:120]}")
            if test:
                verdict, named = test["status"], f"{test['kind']} Test: {test['id']}"
                if verdict == "NOT STARTED":
                    report["announced"].append(named)
                    continue
                if report["stopped"]:
                    report["final"].append((verdict, named))
                if verdict == "FAILED":
                    report["failed_anywhere"].append(named)
            continue
        status = STATUS.match(line)
        if status and status[1] not in STATUSES:
            raise EvidenceError(
                f"{name} line {n} starts with a status in brackets this reader does not "
                f"know: {line[:120]}")
        if line.startswith("[FAILED]"):
            report["other_failures"].append(line)
        elif line.startswith(STOP):
            report["stopped"] = True
        elif line.startswith(AT_LIMIT):
            report["at_limit"] = True
        elif (summary := SUMMARY.match(line)):
            report["summary"] = (int(summary[1]), int(summary[2]))
        elif (progress := PROGRESS.match(line)):
            report["elapsed_s"], report["calls"] = int(progress[1]), int(progress[2])
        elif line.startswith("error "):
            report["errors"].append(line)
    return report
