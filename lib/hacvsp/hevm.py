"""What hevm 0.58.0 writes about `hevm test`, read the way it writes it.

Shapes are pinned by tests/fixtures/hevm-0.58.0. The report is text on stdout, and
every line that carries a status has ANSI colour codes, with or without a terminal.
Four things about it decide how a gate reads it:

  * Each test is announced as `[RUNNING] <name>(<args>)` and judged as `[PASS] <name>`
    or `[FAIL] <name>`, by bare name. `Checking N function(s) in contract <file>:<C>`
    counts the functions of one contract without naming them. A line that says more
    about a test (its counterexample, a trace, the reason a run stopped) is indented
    under it, and under a warning the solver's own message runs on at column 0.
  * `[PASS]` is not evidence that the solver worked. With a solver that is not
    installed, a proof that holds prints `[PASS]` and nothing else.
  * A run that could not finish says so only in `[WARNING]` lines: `hevm was only able
    to partially explore the test ... due to:` and what follows, or `<test> all branches
    reverted`.
  * When nothing matches the prefix, hevm exits 0 and writes nothing at all. When it
    cannot read the project, it writes lines that start with `Error:` and exits 1.

A bracket status this reader has not captured, a line at column 0 in a shape it does not
know, or a verdict for a test nothing announced, is an error naming the report and the
line. It decides nothing: the gate judges what it reports.
"""
from __future__ import annotations

import re

from .evidence import EvidenceError

ANSI = re.compile(r"\x1b\[[0-9;]*m")
CHECKING = re.compile(r"^Checking (\d+) function\(s\) in contract (\S+)$")
STATUS = re.compile(r"^\[([A-Z][A-Z ]*)\]")
STATUSES = ("RUNNING", "PASS", "FAIL", "WARNING")
RUNNING = re.compile(r"^\[RUNNING\] (?P<name>[^\s(]+)(?:\((?P<args>.*)\))?$")
VERDICT = re.compile(r"^\[(?P<verdict>PASS|FAIL)\] (?P<name>\S+)$")
WARNING = re.compile(r"^\[WARNING\] (?P<text>.*)$")


def parse_report(text: str, name: str = "hevm report") -> dict:
    """What the report says, as lists the gate can judge:

      checking          (count, contract) for each "Checking" line
      announced         the bare name of each test hevm started, once per run
      args              {bare name: [the arguments each run was given]}
      verdicts          (PASS or FAIL, bare name) in the order hevm printed them
      passed, failed    bare names with that verdict
      warnings          each WARNING line, with the lines indented under it
      counterexamples   {bare name: the "Counterexample:" line and the lines under it}

    A report with no line at all is returned empty: that is what hevm writes when no
    test matched. A report hevm could not run the project for is an error that carries
    its first line."""
    report = {"checking": [], "announced": [], "args": {}, "verdicts": [], "passed": [],
              "failed": [], "warnings": [], "counterexamples": {}}
    lines = [ANSI.sub("", line) for line in text.splitlines()]
    if not any(line.strip() for line in lines):
        return report
    warnings: list[list[str]] = []
    under: dict[str, list[str]] = {}
    # The list the next detail line belongs to: a test's lines, a warning's lines, or
    # nothing. A warning stays open at column 0 too: the solver's own message runs on
    # there for a line or two.
    owner: list[str] | None = None
    open_warning: list[str] | None = None
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        status = STATUS.match(line.strip())
        if status is not None:
            if status[1] not in STATUSES:
                raise EvidenceError(f"{name} line {n} starts with a status in brackets this "
                                    f"reader does not know: {line.strip()[:120]}")
            open_warning, owner = None, None
            if status[1] == "RUNNING":
                started = RUNNING.match(line.strip())
                if started is None:
                    raise EvidenceError(f"{name} line {n} is about a test in a shape this "
                                        f"reader does not know: {line.strip()[:120]}")
                report["announced"].append(started["name"])
                report["args"].setdefault(started["name"], []).append(started["args"])
                owner = under.setdefault(started["name"], [])
            elif status[1] == "WARNING":
                warned = WARNING.match(line.strip())
                if warned is None:
                    raise EvidenceError(f"{name} line {n} is a warning in a shape this "
                                        f"reader does not know: {line.strip()[:120]}")
                warnings.append([warned["text"].rstrip()])
                owner = open_warning = warnings[-1]
            else:
                judged = VERDICT.match(line.strip())
                if judged is None:
                    raise EvidenceError(f"{name} line {n} is about a test in a shape this "
                                        f"reader does not know: {line.strip()[:120]}")
                report["verdicts"].append((judged["verdict"], judged["name"]))
            continue
        if line[0].isspace():
            if owner is None:
                raise EvidenceError(f"{name} line {n} is indented under nothing: "
                                    f"{line.strip()[:120]}")
            owner.append(line.strip())
            continue
        if line.startswith("Error"):
            raise EvidenceError(f"{name}: hevm could not run: {line[:160]}")
        checking = CHECKING.match(line)
        if checking is not None:
            report["checking"].append((int(checking[1]), checking[2]))
            open_warning = None
        elif open_warning is not None:
            open_warning.append(line.rstrip())
        else:
            raise EvidenceError(f"{name} line {n} is in a shape this reader does not "
                                f"know: {line[:120]}")
    report["failed"] = [named for verdict, named in report["verdicts"] if verdict == "FAIL"]
    report["passed"] = [named for verdict, named in report["verdicts"] if verdict == "PASS"]
    report["warnings"] = ["\n".join(lines) for lines in warnings]
    report["counterexamples"] = {
        named: "\n".join(lines) for named, lines in under.items()
        if any(line.startswith("Counterexample:") for line in lines)}
    return report
