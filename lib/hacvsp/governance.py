"""Governance the auditor controls: suppressions and exceptions.

An entry is data. Whether it is ratified is a signature question, and `ratified()`
answers it from one: a HacsspRatification (lib/hacvsp/sig.py) by a registered auditor
over this engagement, this commit and the two roots defined here. An entry that exists
and is not covered by that signature suppresses nothing. No entry needs a signature of
its own: each is covered through the root, which is why an entry changed, added or
removed after the ratification was signed voids the ratification for both files.

Suppression entries live in governance/suppressions.json inside the engagement,
never in the client's checkout (plan D26). A client-era
target/.security-suppressions.json is read only when the engagement file is
absent. Both present means nobody chose, and that is a failure.

Exception entries live in governance/EXCEPTIONS.json, each of one kind. `coverage`
and `mutation` excuse a function or a mutant. `analysis` excuses a file an engine
could not analyze, and so names a file and nothing narrower.
"""
from __future__ import annotations

import hashlib
import json
import re

from . import engagement as eng_mod
from . import evidence as ev
from . import sig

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


# What a ratification covers for one entry: every field, with each of the three
# locators present and each absent one empty, so that an entry moved from a line range
# to a function never keeps its digest. An exception carries its kind too.
ENTRY_FIELDS = ("tool", "finding_id", "file", "line_range", "function", "package",
                "commit", "justification", "reviewer")


def canonical(entry: dict, kind: str = "suppression") -> bytes:
    """The bytes of one entry as a ratification covers them."""
    record = {name: str(entry.get(name) or "") for name in ENTRY_FIELDS}
    if kind == "exception":
        record["kind"] = str(entry.get("kind") or "")
    return sig.canonical(record)


def root_of(entries: list[dict], kind: str = "suppression") -> str:
    """The digest a ratification names for these entries: the SHA-256 of their digests
    in order. No entry gives the digest of nothing."""
    digests = sorted(hashlib.sha256(canonical(e, kind)).hexdigest() for e in entries)
    return sig.digest("\n".join(digests).encode())


def _cache(run: ev.Run) -> dict:
    """What this run's governance files gave. A gate reads a file twice, once for its
    entries and once for the roots; the second read adds no check twice."""
    return run.__dict__.setdefault("_governance", {})


def load_suppressions(c, run: ev.Run) -> list[dict] | None:
    """Valid entries for the audited commit, or None when they cannot be used."""
    if "suppressions" in _cache(run):
        return _cache(run)["suppressions"]
    found = _load_suppressions(c, run)
    _cache(run)["suppressions"] = found
    return found


def _load_suppressions(c, run: ev.Run) -> list[dict] | None:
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


def load_exceptions(c, run: ev.Run, kind: str | None = None) -> list[dict] | None:
    """Valid exception entries of one kind for the audited commit, or of every kind
    when none is named, or None when the file cannot be used. An absent file means no
    exception is claimed."""
    if "exceptions" not in _cache(run):
        _cache(run)["exceptions"] = _load_exceptions(c, run)
    found = _cache(run)["exceptions"]
    if found is None or kind is None:
        return found
    of_kind = [e for e in found if e.get("kind") == kind]
    c.note(f"{kind}_exceptions", len(of_kind))
    return of_kind


def _load_exceptions(c, run: ev.Run) -> list[dict] | None:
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
        else:
            valid.append(entry)
    c.add("exceptions.valid", not problems, "; ".join(problems[:3]))
    return valid


def ratification_fields(run: ev.Run, suppressions: list[dict], exceptions: list[dict]) -> dict:
    """What a ratification says, without the time it was signed: the engagement, the
    repository, the commit, and the root of every valid entry of each file."""
    meta = eng_mod.load_meta(run.eng)
    commit = (run.meta.get("target") or {}).get("commit")
    name, repo = meta.get("name"), (meta.get("target") or {}).get("repo")
    if not isinstance(name, str) or not name.strip() or not isinstance(repo, str) or not repo.strip():
        # An empty name or repository would be signed as an empty string, and would
        # match every engagement with an empty one.
        raise ev.EvidenceError("engagement.json names no engagement or no repository")
    return {"engagement": name,
            "repo": repo,
            "commit": sig.commit32(commit),
            "suppressionRoot": root_of(suppressions),
            "exceptionsRoot": root_of(exceptions, "exception")}


def ratified(c, run: ev.Run, entries: list[dict], kind: str = "suppression") -> bool:
    """Whether the auditor ratified these entries for this commit: a HacsspRatification
    by a registered auditor over this engagement, this commit, the root of every valid
    suppression and the root of every valid exception. The signature is read through
    `sig.signed`, which adds the checks that say why one does not hold."""
    if not entries:
        c.add(f"{kind}s.none", True, passed=f"no {kind} is in play")
        return True
    suppressions = load_suppressions(c, run)
    exceptions = load_exceptions(c, run)
    if suppressions is None or exceptions is None:
        c.add(f"{kind}s.ratified", False,
              "the governance files cannot be read, so no ratification can be named for them")
        return False
    named = ", ".join(f"{e.get('tool')}/{e.get('finding_id')} at {e.get('file')}" for e in entries[:3])
    stem = sig.STEMS[sig.RATIFICATION]
    stored = f"{sig.SIGNATURES}/{sig.TYPED.format(stem)} and {sig.SIGNATURES}/{sig.SIGNED.format(stem)}"
    if not (c.eng_exists(f"{sig.SIGNATURES}/{sig.TYPED.format(stem)}")
            and c.eng_exists(f"{sig.SIGNATURES}/{sig.SIGNED.format(stem)}")):
        c.add(f"{kind}s.ratified", False,
              f"{len(entries)} {kind} entries exist ({named}) and no ratification covers them: "
              f"the gate reads {stored}. The auditor signs one with `hacvsp sign ratifications`")
        return False
    who = sig.signed(c, run, stem, sig.RATIFICATION, ratification_fields(run, suppressions, exceptions))
    c.add(f"{kind}s.ratified", who is not None,
          f"the stored ratification does not cover these entries for this commit, or no "
          f"registered auditor signed it ({named}); sig:{stem}.valid says which")
    return who is not None
