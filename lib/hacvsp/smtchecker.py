"""What solc 0.8.38's SMTChecker writes in a --standard-json output, read the way it writes it.

Shapes are pinned by tests/fixtures/solc-0.8.38. solc always exits 0, with violations and
without, and a run in which the checker could not work looks like a clean one:

  * A violation is an entry of type Warning whose message starts "CHC: " or "BMC: " and
    ends " here.". Its sourceLocation names the file and the byte offsets, and its
    formattedMessage names the line, after "--> ". The error code does not say what an
    entry is: every CHC violation is 6328, and BMC gives each kind its own (4661 for an
    assertion, 2661 for an overflow).
  * "<engine>: N verification condition(s) proved safe!" is of type Info and has no
    location (1391, 6002). solc prints it for a count above zero only.
  * With no solver, solc still compiles the contract and exits 0. It says so in two
    entries: "Solver z3 was selected for SMTChecker but it is not available." (8158, or
    4458 for a solver that is not in the system) and "<engine> analysis was not possible
    since no Horn (or SMT) solver was found and enabled." (7649, 7710).
  * Pointed at a contract that is not in the source, the checker checks nothing and
    warns: 7400, "Requested contract ... does not exist in source ...".
  * A file that does not compile gives an entry of severity "error" and no contract.
  * Entries the compiler itself writes about the code ('send' is deprecated, and so on)
    are of type Warning with a location. They are counted here and judged by nobody.

An entry in a shape this reader has not captured is an error that names the output and
the entry. It decides nothing: the gate judges what it reports.
"""
from __future__ import annotations

import json
import re

from .evidence import EvidenceError

ENGINES = ("bmc", "chc", "all", "none")
# A violation's message goes on after its first line: "Counterexample:" and the trace.
# Only the first line says what the entry is.
SMT = re.compile(r"^(?P<engine>CHC|BMC): (?P<rest>[^\n]*)")
VIOLATION = re.compile(r"^(?P<what>.+) here\.$")
PROVED = re.compile(r"^(?P<count>\d+) verification condition\(s\) proved safe!")
SOLVER = re.compile(r"^Solver (?P<name>\S+) was selected for SMTChecker but it "
                    r"(?:is not available|was not found in the system)\.$")
NO_ANALYSIS = re.compile(r"^(?:CHC|BMC) analysis was not possible since no (?:Horn|SMT) solver "
                         r"was found and enabled\.")
# Entries without a location that say how the checker was set up.
NOTICES = ("3993", "5724")
NO_SUCH_CONTRACT = "7400"
WHERE = re.compile(r"^\s*--> (?P<file>.+):(?P<line>\d+):\d+:$", re.M)


def _integer(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _load(text: str, name: str) -> dict:
    if not text.strip():
        raise EvidenceError(f"{name} is empty: solc wrote no result")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise EvidenceError(f"{name} is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise EvidenceError(f"{name} is not a JSON object")
    return data


def parse_input(text: str, name: str = "solc input") -> dict:
    """What the runner asked solc, from the standard-JSON input it was given:

      sources   the files whose content is in the input
      engine, targets, solvers, timeout   the model checker's settings (timeout in ms)
      contracts the contracts the checker was limited to, as {source: [names]}, or None

    An input with no source, or without these settings, is an error. A setting with a
    value this reader has not seen is an error too."""
    data = _load(text, name)
    sources, settings = data.get("sources"), data.get("settings")
    if not isinstance(sources, dict) or not sources or not isinstance(settings, dict):
        raise EvidenceError(f"{name} has no sources object and no settings object")
    checker = settings.get("modelChecker")
    if not isinstance(checker, dict):
        raise EvidenceError(f"{name} carries no settings.modelChecker: the checker was off")
    engine, timeout = checker.get("engine"), checker.get("timeout")
    targets, solvers = checker.get("targets"), checker.get("solvers")
    if engine not in ENGINES:
        raise EvidenceError(f"{name}: settings.modelChecker.engine is {engine!r}")
    for label, value in (("targets", targets), ("solvers", solvers)):
        if (not isinstance(value, list) or not value
                or any(not isinstance(t, str) or not t for t in value)):
            raise EvidenceError(f"{name}: settings.modelChecker.{label} is {value!r}")
    if not _integer(timeout) or timeout <= 0:
        raise EvidenceError(f"{name}: settings.modelChecker.timeout is {timeout!r}, "
                            f"not a number of milliseconds")
    limited = checker.get("contracts")
    if limited is not None and not isinstance(limited, dict):
        raise EvidenceError(f"{name}: settings.modelChecker.contracts is {limited!r}")
    return {"sources": sorted(sources), "engine": engine, "targets": list(targets),
            "solvers": list(solvers), "timeout": timeout, "contracts": limited}


def parse_output(text: str, name: str = "solc output") -> dict:
    """What one run says, as lists the gate can judge:

      violations          {engine, what, file, line, start, end} for each "happens here"
      proved_safe         how many verification conditions solc says it proved safe
      solver_unavailable  the entries that say no analysis was possible
      misconfigured       the entries that say the checker was pointed at nothing, and
                          the compiler's refusal of the request itself
      compile_errors      "<type>: <message>" for each entry of severity "error" that is
                          the source's own fault
      compiler_warnings   how many located entries are the compiler's own
      notices             entries without a location about how the checker was set up
      contracts           the contracts solc emitted, as [file, name]
      sources             the files solc compiled
      no_errors_array     solc left the array out, as 0.9.0 does when it has no entry to
                          write; such a result holds no violation and nothing proved safe

    An output that is empty, that is not JSON, or that holds an entry in a shape this
    reader has not captured, is an error naming the output."""
    data = _load(text, name)
    errors, sources, contracts = data.get("errors"), data.get("sources"), data.get("contracts")
    # solc 0.9.0 leaves the array out when it has no entry to write (captured 2026-12-15,
    # tests/fixtures/solc-0.9.0/stdmath-all.json). Such an output still names the files it
    # compiled. One that names none is refused, as before. The result says which is which:
    # a gate reads a result that evaluated nothing for what it is.
    no_errors_array = errors is None and isinstance(sources, dict) and bool(sources)
    if no_errors_array:
        errors = []
    if not isinstance(errors, list):
        raise EvidenceError(f"{name} holds no errors array")
    if sources is not None and not isinstance(sources, dict):
        raise EvidenceError(f"{name}: sources is not an object")
    out = {"violations": [], "proved_safe": 0, "solver_unavailable": [], "misconfigured": [],
           "compile_errors": [], "compiler_warnings": 0, "notices": [], "contracts": [],
           "sources": sorted(sources or {}), "no_errors_array": no_errors_array}
    for file, names in (contracts or {}).items():
        out["contracts"] += [f"{file}:{name}" for name in sorted(names or {})]
    for n, entry in enumerate(errors, 1):
        where = f"{name} errors[{n}]"
        if not isinstance(entry, dict) or not isinstance(entry.get("message"), str):
            raise EvidenceError(f"{where} is not an entry with a message")
        message, kind, severity = entry["message"], entry.get("type"), entry.get("severity")
        code, location = str(entry.get("errorCode")), entry.get("sourceLocation")
        if severity == "error":
            if kind == "JSONError":
                # The compiler refused the request itself, and compiled nothing: solc 0.9.0
                # for the bmc engine (captured 2026-12-15, tests/fixtures/solc-0.9.0/smtprobe-bmc.json).
                out["misconfigured"].append(message)
            else:
                out["compile_errors"].append(f"{kind}: {message}")
            continue
        if kind not in ("Warning", "Info") or severity not in ("warning", "info"):
            raise EvidenceError(f"{where} is of type {kind!r} and severity {severity!r}, "
                                f"a shape this reader does not know: {message[:120]}")
        smt = SMT.match(message)
        if smt is None and (SOLVER.match(message) or NO_ANALYSIS.match(message)):
            out["solver_unavailable"].append(message)
        elif smt is not None and kind == "Warning":
            out["violations"].append(_violation(smt, entry, where))
        elif smt is not None and PROVED.match(smt["rest"]):
            out["proved_safe"] += int(PROVED.match(smt["rest"])["count"])
        elif smt is not None:
            out["notices"].append(message)
        elif _located(location):
            out["compiler_warnings"] += 1
        elif code in NOTICES:
            out["notices"].append(message)
        elif code == NO_SUCH_CONTRACT:
            out["misconfigured"].append(message)
        else:
            raise EvidenceError(f"{where} is an entry this reader does not know "
                                f"(code {code}, {kind}): {message[:120]}")
    return out


def _located(location) -> bool:
    return isinstance(location, dict) and isinstance(location.get("file"), str)


def _violation(smt, entry: dict, where: str) -> dict:
    """One violation: its engine, its kind, and where it is."""
    message = entry["message"]
    violation = VIOLATION.match(smt["rest"])
    location = entry.get("sourceLocation") or {}
    start, end = location.get("start"), location.get("end")
    if (violation is None or not _located(location)
            or not _integer(start) or not _integer(end)):
        raise EvidenceError(f"{where} is a checker warning in a shape this reader does not "
                            f"know, or with no location: {message[:120]}")
    line = WHERE.search(entry.get("formattedMessage") or "")
    if line is None or line["file"] != location["file"]:
        raise EvidenceError(f"{where} gives no line for {location['file']}: "
                            f"{(entry.get('formattedMessage') or '')[:120]!r}")
    what = violation["what"]
    # "<Kind> happens here." names its kind without the verb, as an auditor writes it.
    if what.endswith(" happens"):
        what = what[:-len(" happens")]
    return {"engine": smt["engine"], "what": what, "file": location["file"],
            "line": int(line["line"]), "start": start, "end": end}
