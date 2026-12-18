"""Stage 5 gate: storage layout and upgradeability.

With a baseline commit declared, every current contract is either diffed against
the baseline or recorded new, and each diff is re-derived here from the two
layouts rather than read from a report. A contract that can be initialized must
have been examined. A Diamond must have real 4-byte selectors with no collisions.
"""
from __future__ import annotations

import io
import subprocess
import tarfile

from .. import engagement as eng_mod
from .. import evidence as ev
from ..gatecore import Collector
from ..pipetools import load

CURRENT = "storage-layouts-current/"
BASELINE = "storage-layouts-baseline/"
MANIFEST = "storage-baseline-manifest.json"
INITIALIZER = "initializer-check.json"
SELECTORS = "diamond-selector-check.json"
DIFF_REPORT = "storage-layout-diff-{name}.json"
DIAMOND = ("diamond", "erc-2535", "erc2535")


def _is_diamond(eng_dir) -> bool:
    applicability = eng_mod.load_meta(eng_dir).get("applicability") or {}
    declared = [str(a).lower() for a in (applicability.get("proxy_architectures") or [])]
    return any(token in arch for arch in declared for token in DIAMOND)


def _initializer(c: Collector, run: ev.Run) -> None:
    init = c.json(INITIALIZER)
    if init is None or not c.is_dict("initializer.shape", init):
        return
    issues = init.get("issues")
    initializable = init.get("initializable_contracts")
    checked = init.get("checked")
    if not (c.is_list("initializer.issues", issues)
            and c.is_list("initializer.initializable", initializable)
            and c.check("initializer.checked", lambda: _checked(checked))):
        return
    if initializable:
        c.add("initializer.lock", checked > 0 and not issues,
              f"{len(initializable)} contract(s) can be initialized, {checked} examined, "
              f"{len(issues)} without a constructor lock: "
              + "; ".join(str(i) for i in issues[:3]))
    else:
        c.add("initializer.lock", not issues, "; ".join(str(i) for i in issues[:3]))
    c.note("initializer_checked", checked)


def _checked(value) -> bool:
    """For `c.check`: a whole number, or the check fails saying what it read."""
    if not ev.is_count(value):
        raise ev.EvidenceError(f"checked count is {value!r}")
    return True


def _sources(run: ev.Run, commit: str, what: str) -> dict[str, str]:
    """The Solidity sources under src/ at `commit`, read from the client's own
    repository with `git archive`, which writes nothing. A commit that is not there is
    refused. So is one with no src/ tree: nothing was read, and an empty result is not a
    pass. (The tool reads a missing src/ as no namespace. A project whose sources live
    elsewhere needs the runner to name that directory; until then this gate refuses.)"""
    repo = run.eng / "target"
    res = subprocess.run(["git", "-C", str(repo), "archive", commit, "src"],
                         capture_output=True, env=ev.GIT_OPTIONAL_LOCKS)
    if res.returncode != 0:
        if b"did not match" in res.stderr:
            raise ev.EvidenceError(f"the {what} commit {commit[:12]} holds no src/ tree: no source "
                                   "was read for the namespace check")
        raise ev.EvidenceError(f"the {what} commit {commit[:12]} cannot be read from the checkout: "
                               + res.stderr.decode("utf-8", "replace").strip()[:160])
    out = {}
    with tarfile.open(fileobj=io.BytesIO(res.stdout)) as tar:
        for member in tar.getmembers():
            if member.isfile() and member.name.endswith(".sol"):
                out[member.name] = tar.extractfile(member).read().decode("utf-8", "replace")
    return out


def _namespaces(run: ev.Run, declared: str) -> list[dict]:
    """The namespace issues, derived again here from the sources of the two commits in
    the client's own repository, with the tool's own rule. Until 2026-12-18 the sealed
    report's list was taken as it stood, since a layout holds no namespace."""
    diff = load("layout-diff")
    commit = (run.meta.get("target") or {}).get("commit")
    if not commit:
        raise ev.EvidenceError("the run records no commit, so its sources cannot be read")

    def strings(at: str, what: str) -> set:
        return set().union(*(diff.namespaces_in(text) for text in _sources(run, at, what).values()))

    return diff.namespace_issues(strings(declared, "baseline"), strings(commit, "current"))


def _rederived(run: ev.Run, name: str, declared: str):
    """Diff the two layouts again, here, and compare with the sealed report. The
    namespace issues are read again from the sources of the two commits."""
    diff = load("layout-diff")
    base = run.json(f"{BASELINE}{name}.json")
    current = run.json(f"{CURRENT}{name}.json")
    mine = diff.diff_layouts(base, current, name)
    sealed = run.json(DIFF_REPORT.format(name=name))
    for key in ("collisions", "gap_issues", "namespace_issues"):
        if not isinstance(sealed.get(key), list):
            raise ev.EvidenceError(f"{DIFF_REPORT.format(name=name)}: '{key}' is missing or not a list")
    disagrees = [key for key in ("collisions", "gap_issues") if sealed[key] != mine[key]]
    if disagrees:
        raise ev.EvidenceError(f"{DIFF_REPORT.format(name=name)} does not match a fresh diff "
                               f"of the two layouts ({', '.join(disagrees)})")
    namespaces = _namespaces(run, declared)
    if sealed["namespace_issues"] != namespaces:
        raise ev.EvidenceError(f"{DIFF_REPORT.format(name=name)} does not match the sources of the "
                               "two commits: it names the namespace issues "
                               f"{sealed['namespace_issues'][:2]} and they hold {namespaces[:2]}")
    problems = (list(mine["collisions"]) + list(mine["gap_issues"]) + list(namespaces))
    detail = f"{name}: " + "; ".join(str(p) for p in problems[:3])
    return not problems, detail


def _baseline(c: Collector, run: ev.Run, current: list[str]) -> None:
    declared = eng_mod.load_meta(run.eng).get("baseline_commit")
    manifest = c.json(MANIFEST)
    names = [rel.rsplit("/", 1)[-1][:-5] for rel in current]
    if not declared:
        undeclared = manifest is not None and (
            manifest.get("baseline_commit") is not None or bool(run.names("storage-layout-diff-")))
        c.add("baseline.undeclared", not undeclared,
              "no baseline commit is declared, yet baseline evidence exists")
        c.note("baseline", None)
        return
    c.note("baseline", declared)
    if manifest is None or not c.is_dict("manifest.shape", manifest):
        return
    c.add("baseline.same", manifest.get("baseline_commit") == declared,
          f"the manifest diffs against {manifest.get('baseline_commit')}, "
          f"the engagement declares {declared}")
    statuses = manifest.get("contracts")
    if not c.is_dict("manifest.contracts", statuses):
        return
    unlisted = [n for n in names if n not in statuses]
    c.add("baseline.covered", bool(names) and not unlisted,
          f"no baseline status for: {unlisted[:4]}" if unlisted else
          ("" if names else "no current layout"))
    for name in names:
        entry = statuses.get(name)
        status = entry.get("status") if isinstance(entry, dict) else entry
        if status == "diffed":
            c.check(f"baseline.diff:{name}", lambda name=name: _rederived(run, name, declared))
        elif status == "new":
            c.add(f"baseline.new:{name}", not run.has(f"{BASELINE}{name}.json"),
                  f"{name} is recorded new, yet the baseline has a layout for it")
        else:
            c.add(f"baseline.status:{name}", False,
                  f"{name}: status {status!r}; expected diffed or new")


def _selectors(c: Collector, run: ev.Run) -> None:
    selectors = c.json(SELECTORS)
    if selectors is None or not c.is_dict("selectors.shape", selectors):
        return
    collisions = selectors.get("collisions")
    scanned = selectors.get("contracts_scanned")
    if not (c.is_list("selectors.collisions", collisions)
            and c.check("selectors.scanned", lambda: _checked(scanned))):
        return
    detail = "; ".join(str(x) for x in collisions[:3])
    if _is_diamond(run.eng):
        c.add("diamond.selectors", scanned > 0 and not collisions,
              ("no contract was scanned for selectors" if scanned == 0 else detail))
    else:
        c.add("selectors.reported", not collisions, detail, blocking=False)
    c.note("selector_collisions", len(collisions))


def evaluate(c: Collector, run: ev.Run) -> None:
    current = c.files(CURRENT)
    c.add("storage.extracted", bool(current),
          "" if current else f"no storage layouts extracted ({CURRENT})")
    _initializer(c, run)
    _baseline(c, run, current)
    _selectors(c, run)
