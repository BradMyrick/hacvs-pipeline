"""Governance the auditor controls: suppressions and exceptions.

An entry is data. Whether it is ratified is a signature question. `ratified()`
answers it, and until lib/hacvsp/sig.py lands with the wallet registry it answers
no for every entry that exists, so a gate that wants to honor one fails instead of
guessing.

Suppression entries live in governance/suppressions.json inside the engagement,
never in the client's checkout (plan D26). A client-era
target/.security-suppressions.json is read only when the engagement file is
absent. Both present means nobody chose, and that is a failure.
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


def _valid(entry, commit: str) -> str | None:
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
    if _unlocated(entry):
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
        c.add("suppressions.single_source", True, "no suppressions file; nothing is suppressed")
        return []
    c.add("suppressions.single_source", True, f"reading {path.relative_to(run.eng)}")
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


def ratified(c, run: ev.Run, entries: list[dict]) -> bool:
    """Whether the auditor ratified these entries for this commit."""
    if not entries:
        c.add("suppressions.none", True, "no suppression is in play")
        return True
    c.add("suppressions.ratified", False,
          f"{len(entries)} suppression entries exist and nothing can verify a ratification "
          "until the wallet registry lands")
    return False
