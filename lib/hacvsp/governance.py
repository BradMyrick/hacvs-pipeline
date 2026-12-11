"""Governance the auditor controls: suppressions and exceptions.

An entry is data. Whether it is ratified is a signature question. `ratified()`
answers it, and until lib/hacvsp/sig.py lands with the wallet registry it answers
no for every entry that exists, so a gate that wants to honor one fails instead of
guessing.

Suppression entries live in governance/suppressions.json inside the engagement,
never in the client's checkout (plan D26). A client-era
target/.security-suppressions.json is read only when the engagement file is
absent. Both present means nobody chose, and that is a failure.

Exception entries live in governance/EXCEPTIONS.json, each of one kind. `coverage`
and `mutation` excuse a function or a mutant. `analysis` excuses a file an engine
could not analyze, and so names a file and nothing narrower.
"""
from __future__ import annotations

import json
import re

from . import evidence as ev

SUPPRESSIONS = "governance/suppressions.json"
LEGACY_SUPPRESSIONS = "target/.security-suppressions.json"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
# A suppression is specific or it is a mute button. These three may never be empty.
REQUIRED = ("tool", "finding_id", "file")
FORBIDDEN_TOOLS = ("any", "*")


# A dependency finding (a CVE in a package) is located by the package. A code
# finding is located by a line range or a function. One of the three is required.
LOCATORS = ("line_range", "function", "package")


def _unlocated(entry: dict) -> bool:
    return not any(str(entry.get(k, "")).strip() for k in LOCATORS)


def _valid(entry, commit: str, whole_file: bool = False) -> str | None:
    if not isinstance(entry, dict):
        return "entry is not an object"
    for field in REQUIRED:
        if not str(entry.get(field, "")).strip():
            return f"missing {field}"
    if entry["tool"].strip().lower() in FORBIDDEN_TOOLS:
        return f"tool {entry['tool']!r} would suppress every engine"
    if not str(entry.get("justification", "")).strip():
        return "missing justification"
    if not str(entry.get("reviewer", "")).strip():
        return "missing reviewer"
    if entry.get("commit") != commit:
        return f"commit {entry.get('commit')!r} is not the audited commit"
    if _unlocated(entry) and not whole_file:
        return "needs a line_range, a function or a package"
    return None


def load_suppressions(c, run: ev.Run) -> list[dict] | None:
    """Valid entries for the audited commit, or None when they cannot be used."""
    new = run.eng / SUPPRESSIONS
    legacy = run.eng / LEGACY_SUPPRESSIONS
    commit = (run.meta.get("target") or {}).get("commit")
    if new.exists() and legacy.exists():
        c.add("suppressions.single_source", False,
              f"both {SUPPRESSIONS} and {LEGACY_SUPPRESSIONS} exist; keep one")
        return None
    path = new if new.exists() else legacy
    if path is None or not path.is_file():
        c.add("suppressions.single_source", True,
              passed="no suppressions file; nothing is suppressed")
        return []
    c.add("suppressions.single_source", True, passed=f"reading {path.relative_to(run.eng)}")
    try:
        entries = json.loads(path.read_text())
    except ValueError as exc:
        c.add("suppressions.parse", False, f"{path.name} unparseable: {exc}")
        return None
    if not isinstance(entries, list):
        c.add("suppressions.parse", False, f"{path.name} is not a JSON array")
        return None
    valid, problems = [], []
    for i, entry in enumerate(entries):
        problem = _valid(entry, commit)
        if problem:
            problems.append(f"entry[{i}] ({entry.get('finding_id') if isinstance(entry, dict) else '?'}): {problem}")
        else:
            valid.append(entry)
    c.add("suppressions.valid", not problems, "; ".join(problems[:3]))
    c.note("suppression_count", len(entries))
    return valid


def covers(entry: dict, *, tool: str, finding_id: str, file: str | None = None,
           function: str | None = None, line_range: str | None = None,
           package: str | None = None) -> bool:
    """Whether one valid entry covers one finding. Every field the finding names
    must match, and the entry must locate the finding the way the finding is
    located: a dependency by package, code by line range or function."""
    if entry["tool"].strip().lower() != tool.lower():
        return False
    if entry["finding_id"] != finding_id:
        return False
    if file is not None and entry["file"] != file:
        return False
    want_package = str(entry.get("package", "")).strip()
    if want_package:
        return package is not None and want_package == package
    want_function = str(entry.get("function", "")).strip()
    if want_function:
        return function is not None and want_function == function
    if line_range is None:
        return False
    return _overlap(entry.get("line_range", ""), line_range)


def _overlap(a: str, b: str) -> bool:
    def parse(rng: str):
        m = re.match(r"^(\d+)(?:-(\d+))?$", str(rng or "").strip())
        if not m:
            return None
        return int(m.group(1)), int(m.group(2) or m.group(1))

    ra, rb = parse(a), parse(b)
    if ra is None or rb is None:
        return False
    return not (ra[1] < rb[0] or rb[1] < ra[0])


EXCEPTIONS = "governance/EXCEPTIONS.json"
EXCEPTION_KINDS = ("coverage", "mutation", "analysis")
# An exception of these kinds is about a whole file: an engine could not analyze
# it. The file is where it points, so it needs no line, function or package.
FILE_KINDS = ("analysis",)
EXCEPTION_FIELDS = REQUIRED + ("kind",)


def _valid_exception(entry, commit: str) -> str | None:
    if not isinstance(entry, dict):
        return "entry is not an object"
    problem = _valid(entry, commit, whole_file=entry.get("kind") in FILE_KINDS)
    if problem:
        return problem
    if entry.get("kind") not in EXCEPTION_KINDS:
        return f"kind {entry.get('kind')!r} is not one of {EXCEPTION_KINDS}"
    return None


def load_exceptions(c, run: ev.Run, kind: str) -> list[dict] | None:
    """Valid exception entries of one kind for the audited commit, or None when
    the file cannot be used. An absent file means no exception is claimed."""
    path = run.eng / EXCEPTIONS
    commit = (run.meta.get("target") or {}).get("commit")
    if not path.is_file():
        c.add("exceptions.file", True, passed=f"no {EXCEPTIONS}; no exception is claimed")
        return []
    try:
        entries = json.loads(path.read_text())
    except ValueError as exc:
        c.add("exceptions.file", False, f"{EXCEPTIONS} unparseable: {exc}")
        return None
    if not isinstance(entries, list):
        c.add("exceptions.file", False, f"{EXCEPTIONS} is not a JSON array")
        return None
    valid, problems = [], []
    for i, entry in enumerate(entries):
        problem = _valid_exception(entry, commit)
        if problem:
            problems.append(f"entry[{i}]: {problem}")
        elif entry.get("kind") == kind:
            valid.append(entry)
    c.add("exceptions.valid", not problems, "; ".join(problems[:3]))
    c.note(f"{kind}_exceptions", len(valid))
    return valid


def ratified(c, run: ev.Run, entries: list[dict], kind: str = "suppression") -> bool:
    """Whether the auditor ratified these entries for this commit."""
    if not entries:
        c.add(f"{kind}s.none", True, passed=f"no {kind} is in play")
        return True
    named = ", ".join(f"{e.get('tool')}/{e.get('finding_id')} at {e.get('file')}"
                      for e in entries[:3])
    c.add(f"{kind}s.ratified", False,
          f"{len(entries)} {kind} entries exist ({named}) and nothing can verify a "
          "ratification of them until the wallet registry lands")
    return False
