"""What Kontrol 1.0.255 writes about its proofs, read the way it writes it.

Shapes are pinned by tests/fixtures/kontrol-1.0.255. Four things about its output
decide how a gate reads it:

  * `kontrol list` is the account to trust. One record per proof on disk: its id,
    `status: ProofStatus.<NAME>`, and counts. pyk's ProofStatus has three members,
    PASSED, FAILED and PENDING, and all three were captured. A proof that ran out of
    iterations is printed `PROOF FAILED` on stdout and recorded PENDING.
  * A record says more than its status. A FAILED one can hold one node pending,
    because `fail-fast` stops a proof at its first failure. `vacuous` counts the
    nodes the engine found no state reaches.
  * `kontrol prove` prints the functions it selected, one per line under
    `Selected functions:`, and at the end of each proof `✨ PROOF PASSED ✨ <id>` or
    `❌ PROOF FAILED ❌ <id>`. Long names wrap at 80 columns, onto the next line.
    Its per-function progress lines are truncated with `…` and name nothing.
  * `kontrol list` lists every proof on disk, from any run. `kontrol prove` reports
    a proof that is already there without running it. A run that stopped early can
    leave the list empty.

A proof's id is `<contract>.<function>(<args>):<version>`, and the contract is
written with `%` in place of `/`, as `test%proofs%HoldsProbe.test_Proof_x(uint256):0`.

A line in a shape this reader does not know, or a record without its status or
without one of its counts, is an error naming the file and the line. It decides
nothing: the gate judges what it reports.
"""
from __future__ import annotations

import re

from .evidence import EvidenceError

STATUSES = ("PASSED", "FAILED", "PENDING")
COUNTS = ("nodes", "pending", "failing", "vacuous", "stuck", "terminal", "refuted", "bounded")
RECORD = re.compile(r"^APRProof: (?P<id>\S+)$")
FIELD = re.compile(r"^ {4}(?P<key>[a-z ]+): ?(?P<value>.*)$")
SUBPROOFS = re.compile(r"^Subproofs: (?P<n>\d+)$")
STATUS = re.compile(r"^ProofStatus\.(?P<name>[A-Z]+)$")
# <contract>.<function>(<args>)[:<version>]. The contract holds no dot.
ID = re.compile(r"^(?P<contract>[^.\s()]+)\.(?P<function>[^.\s()]+)"
                r"(?:\((?P<args>[^()]*)\))?(?::(?P<version>\d+))?$")
SELECTED = re.compile(r"^Selected functions: (?P<first>.*)$")
UNDER = " " * 20
MARKER = re.compile(r"^(?P<verdict>✨ PROOF PASSED ✨|❌ PROOF FAILED ❌) ?(?P<rest>.*)$")
VERDICT = {"✨ PROOF PASSED ✨": "PASSED", "❌ PROOF FAILED ❌": "FAILED"}
FAILURE_SUMMARY = re.compile(r"^\d+ Failure nodes\. \(\d+ pending and \d+ failing\)$")
BUILT = "✅ Success! Kontrol project built 💪"
# A line that continues the one above it, where the console wrapped it at 80 columns.
WRAPS = re.compile(r"^[a-z]")
# A reason that ends in one of these was cut by the console, not by Kontrol.
UNFINISHED = "abcdefghijklmnopqrstuvwxyz"
BUILD_FAILED = re.compile(r"^An error occurred while building your Kontrol project: ?(?P<why>.*)$")
LOGGED = re.compile(r"^WARNING \d{4}-\d{2}-\d{2} [\d:,]+ (?P<logger>\S+) - (?P<message>.*)$")
EARLY = re.compile(r"^Terminating proof early because fail_fast is set: (?P<id>\S+)$")
NOT_A_TEST = "is not prefixed with 'test', 'prove', or 'check'"
# What Kontrol itself counts as a test. The rest is not reported as failing.
TEST_PREFIXES = ("test", "prove", "check")


def split_id(proof_id: str) -> dict:
    """A proof's id in its parts: contract, function (bare name), args, version.
    An id in another shape is an error."""
    m = ID.match(proof_id)
    if m is None:
        raise EvidenceError(f"{proof_id!r} is not a proof id <contract>.<function>(<args>):<version>")
    return {"id": proof_id, "contract": m["contract"], "function": m["function"],
            "args": m["args"] or "", "version": int(m["version"]) if m["version"] is not None else None}


def _whole(text: str) -> bool:
    return ID.match(text) is not None


def parse_list(text: str, name: str = "kontrol list") -> list[dict]:
    """Every record of the list, in order:

      id, contract, function, args, version   from the first line
      status                                 PASSED, FAILED or PENDING
      counts                                 {nodes, pending, failing, vacuous, stuck,
                                             terminal, refuted, bounded}, each an integer
      admitted, execution_time, subproofs    as written

    A list with nothing on it is an empty list: that is what Kontrol prints when the
    project holds no proof. A status other than the three pyk defines, a count that is
    not a number, a record without its status or without one of its counts, or a line in
    a shape this reader does not know, is an error naming the list and the line."""
    records, current, fields = [], None, {}

    def close():
        nonlocal current, fields
        if current is None:
            return
        missing = [k for k in ("status",) + COUNTS if k not in fields]
        if missing:
            raise EvidenceError(f"{name}: the record of {current['id']} has no {', '.join(missing)}")
        current.update(fields)
        records.append(current)
        current, fields = None, {}

    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        record = RECORD.match(line)
        if record is not None:
            close()
            current = split_id(record["id"])
            continue
        if current is None:
            raise EvidenceError(f"{name} line {n} is in a shape this reader does not know: {line[:120]}")
        if SUBPROOFS.match(line):
            fields["subproofs"] = int(SUBPROOFS.match(line)["n"])
            continue
        field = FIELD.match(line)
        if field is None:
            raise EvidenceError(f"{name} line {n} is in a shape this reader does not know: {line[:120]}")
        key, value = field["key"], field["value"].strip()
        if key == "status":
            status = STATUS.match(value)
            if status is None or status["name"] not in STATUSES:
                raise EvidenceError(f"{name} line {n} gives a status this reader has not captured: {value}")
            fields["status"] = status["name"]
        elif key in COUNTS:
            if not value.isdigit():
                raise EvidenceError(f"{name} line {n}: {key} is {value!r}, not a count")
            fields[key] = int(value)
        elif key == "admitted":
            if value not in ("True", "False"):
                raise EvidenceError(f"{name} line {n}: admitted is {value!r}")
            fields["admitted"] = value == "True"
        elif key == "execution time":
            fields["execution_time"] = value
        else:
            raise EvidenceError(f"{name} line {n} is a field this reader does not know: {line.strip()[:120]}")
    close()
    return records


def _selected(lines: list[str], n: int) -> tuple[list[str], int]:
    """The ids under `Selected functions:`, each long one joined where it wrapped at
    80 columns. A wrapped name continues on the next line with no indent. Returns the
    ids and the number of the first line after the block."""
    found = [SELECTED.match(lines[n].rstrip())["first"].strip()]
    n += 1
    while n < len(lines):
        line = lines[n]
        if not line.startswith(UNDER):
            if not (found and not _whole(found[-1]) and line.strip() and not line.startswith(" ")):
                break
        n += 1
        piece = line.strip()
        if not piece:
            continue
        if found and not _whole(found[-1]):
            found[-1] += piece  # the id before is a name wrapped onto this line
        else:
            found.append(piece)
    return found, n


def parse_prove(text: str, name: str = "kontrol prove log") -> dict:
    """What the run printed on stdout:

      selected   the ids it set out to check, as printed, without their version
      markers    (PASSED or FAILED, id with its version) in the order printed
      failures   the line that counts the failure nodes, or None

    An empty log is an error: Kontrol writes a header before it does anything."""
    lines = text.splitlines()
    if not any(line.strip() for line in lines):
        raise EvidenceError(f"{name} is empty: kontrol prove wrote nothing")
    out = {"selected": [], "markers": [], "failures": None}
    n = 0
    while n < len(lines):
        line = lines[n].rstrip()
        n += 1
        if line.startswith("Selected functions: "):
            out["selected"], n = _selected(lines, n - 1)
            continue
        marker = MARKER.match(line)
        if marker is None:
            if FAILURE_SUMMARY.match(line):
                out["failures"] = line
            continue
        # A long id is printed on the next line, or runs on onto it.
        rest = marker["rest"].strip()
        while ((not rest or not _whole(rest)) and n < len(lines) and lines[n].strip()
               and not lines[n].startswith(("⏳", "✨", "❌", " "))):
            rest += lines[n].strip()
            n += 1
        if not _whole(rest):
            raise EvidenceError(f"{name}: a proof marker is followed by no id: {line[:120]}")
        out["markers"].append((VERDICT[marker["verdict"]], rest))
    return out


def parse_stderr(text: str, name: str = "kontrol prove stderr") -> dict:
    """What the run logged on stderr:

      early       the ids of the proofs fail-fast stopped at their first failure
      not_tests   how many selected functions Kontrol warned are not tests
      error       the last line of a traceback, or None

    Kontrol reports a function that is not prefixed test, prove or check as passing
    even where it reverts, so those are counted for the gate to name."""
    out = {"early": [], "not_tests": 0, "error": None}
    lines = text.splitlines()
    for n, line in enumerate(lines):
        logged = LOGGED.match(line)
        if logged:
            early = EARLY.match(logged["message"])
            if early:
                out["early"].append(early["id"])
            elif NOT_A_TEST in logged["message"]:
                out["not_tests"] += 1
        elif line.startswith("Traceback (most recent call last)") and out["error"] is None:
            after = [x.strip() for x in lines[n + 1:] if x.strip()]
            out["error"] = after[-1][:200] if after else "Traceback (most recent call last)"
    return out


def parse_build(text: str, name: str = "kontrol build log") -> str | None:
    """Why the build failed, as Kontrol printed it, or None when it succeeded. The
    reason can wrap onto the next line, which starts at column 0 with a lowercase
    letter while the reason ends in one. The compiler's errors follow it, one to a
    line. The source excerpt under an error is left out."""
    lines = [line for line in text.splitlines() if line.strip()]
    if BUILT in lines:
        return None
    if not lines:
        raise EvidenceError(f"{name} is empty: kontrol build wrote nothing")
    for n, line in enumerate(lines):
        failed = BUILD_FAILED.match(line)
        if failed is None:
            continue
        why = failed["why"]
        for more in lines[n + 1:]:
            more = more.rstrip()
            if WRAPS.match(more) and why.rstrip()[-1:] in UNFINISHED:
                why = why.rstrip() + " " + more.strip()  # the reason continued on this line
            elif more.startswith("Error"):
                why = why.strip() + " " + more.strip()
            else:
                break
        return why.strip()[:300]
    return lines[-1][:300]


def is_test(function: str) -> bool:
    """Whether Kontrol reports this function as failing where it reverts."""
    return function.startswith(TEST_PREFIXES)
