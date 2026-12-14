"""Stage 3 gate: spec linting and static analysis (Slither and Solhint).

Both primary engine reports (slither-report.json, solhint-report.json) and the
record of the copy Solhint linted (solhint-directives.json) are read directly
from the sealed run. The runner's static-analysis-summary.json is not consulted.

A finding of critical, high or medium severity blocks unless a specific, valid
suppression in governance/suppressions.json covers its engine, check id, exact
file and line range (or function) for the pinned commit, and a verified EIP-712
ratification covers the governance roots.

scribble-annotations.json lists the lines under src/ that hold `#if_succeeds`.
Scribble is retired from this stage (plan D62), so each is a property the client
wrote that nothing in the pipeline ran: the gate keeps the list in the verdict
and names it for the auditor, without failing the stage on it.
"""
from __future__ import annotations

import json
import re

from .. import evidence as ev
from .. import governance
from ..gatecore import Collector
from ..pipetools import load

SLITHER_REPORT = "slither-report.json"
SOLHINT_REPORT = "solhint-report.json"
SOLHINT_DIRECTIVES = "solhint-directives.json"
ANNOTATIONS = "scribble-annotations.json"
DIRECTIVE = "#if_succeeds"
SOURCE_DIR = "src"
BLOCKING = ("critical", "high", "medium")
SEVERITIES = ("critical", "high", "medium", "low", "info")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _pos_int(value) -> bool:
    return type(value) is int and value > 0


def _nonneg_int(value) -> bool:
    return type(value) is int and value >= 0


def _validate_directives(data: dict) -> tuple[set[str], list[dict], int]:
    """Validate solhint-directives.json and return (expected_paths, directives, files_copied)."""
    source_dir = data.get("source_dir")
    if not isinstance(source_dir, str) or not source_dir.strip():
        raise ev.EvidenceError(f"{SOLHINT_DIRECTIVES}: source_dir must be a non-empty string")
    source_dir = source_dir.strip("/")
    if not source_dir:
        raise ev.EvidenceError(f"{SOLHINT_DIRECTIVES}: source_dir must name a directory")

    files_copied = data.get("files_copied")
    if not _pos_int(files_copied):
        raise ev.EvidenceError(
            f"{SOLHINT_DIRECTIVES}: files_copied is {files_copied!r}; at least one .sol file must be linted")
    files_rewritten = data.get("files_rewritten")
    if not _nonneg_int(files_rewritten) or files_rewritten > files_copied:
        raise ev.EvidenceError(
            f"{SOLHINT_DIRECTIVES}: files_rewritten is {files_rewritten!r} for {files_copied} copied file(s)")

    files = data.get("files")
    if not isinstance(files, list) or len(files) != files_copied:
        raise ev.EvidenceError(
            f"{SOLHINT_DIRECTIVES}: files has {len(files) if isinstance(files, list) else type(files).__name__}, "
            f"expected {files_copied} entries")

    copied_rel: set[str] = set()
    rewritten_rel: set[str] = set()
    for i, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise ev.EvidenceError(f"{SOLHINT_DIRECTIVES}: files[{i}] is not an object")
        rel = entry.get("file")
        if not isinstance(rel, str) or not rel.strip():
            raise ev.EvidenceError(f"{SOLHINT_DIRECTIVES}: files[{i}] has no file path")
        if rel in copied_rel:
            raise ev.EvidenceError(f"{SOLHINT_DIRECTIVES}: duplicate file entry {rel!r}")
        sha = entry.get("sha256")
        copy_sha = entry.get("copy_sha256")
        if not (isinstance(sha, str) and SHA256_RE.match(sha)
                and isinstance(copy_sha, str) and SHA256_RE.match(copy_sha)):
            raise ev.EvidenceError(
                f"{SOLHINT_DIRECTIVES}: files[{i}] ({rel}) has invalid sha256 or copy_sha256")
        copied_rel.add(rel)
        if sha != copy_sha:
            rewritten_rel.add(rel)

    if len(rewritten_rel) != files_rewritten:
        raise ev.EvidenceError(
            f"{SOLHINT_DIRECTIVES}: files_rewritten is {files_rewritten}, "
            f"but {len(rewritten_rel)} file(s) differ between sha256 and copy_sha256")

    directives = data.get("directives")
    if not isinstance(directives, list):
        raise ev.EvidenceError(f"{SOLHINT_DIRECTIVES}: directives must be a list")

    directive_files: set[str] = set()
    for i, d in enumerate(directives):
        if not isinstance(d, dict):
            raise ev.EvidenceError(f"{SOLHINT_DIRECTIVES}: directives[{i}] is not an object")
        rel = d.get("file")
        line = d.get("line")
        text = d.get("text")
        if not isinstance(rel, str) or rel not in copied_rel:
            raise ev.EvidenceError(
                f"{SOLHINT_DIRECTIVES}: directives[{i}] names file {rel!r}, which is not in files")
        if not _pos_int(line):
            raise ev.EvidenceError(
                f"{SOLHINT_DIRECTIVES}: directives[{i}] ({rel}) has invalid line {line!r}")
        if not isinstance(text, str):
            raise ev.EvidenceError(
                f"{SOLHINT_DIRECTIVES}: directives[{i}] ({rel}:{line}) has non-string text")
        directive_files.add(rel)

    if directive_files != rewritten_rel:
        raise ev.EvidenceError(
            f"{SOLHINT_DIRECTIVES}: directives name {sorted(directive_files)}, "
            f"but rewritten files are {sorted(rewritten_rel)}")

    expected_paths = {f"{source_dir}/{rel}" for rel in copied_rel}
    return expected_paths, directives, files_copied


def _annotations(c: Collector, run: ev.Run) -> None:
    """scribble-annotations.json, as the runner's helper writes it (annotations.py):
    the lines under src/ that hold `#if_succeeds`."""
    data = c.json(ANNOTATIONS)
    if data is None or not c.is_dict("annotations.shape", data):
        return

    def listed():
        if data.get("source_dir") != SOURCE_DIR:
            raise ev.EvidenceError(f"it reads {data.get('source_dir')!r}, not {SOURCE_DIR!r}")
        found, files = data.get("found"), data.get("files")
        if not isinstance(found, list) or not isinstance(files, list):
            raise ev.EvidenceError("found and files are not lists")
        seen = set()
        for entry in found:
            where = (entry.get("file"), entry.get("line")) if isinstance(entry, dict) else None
            if (not isinstance(entry, dict) or not isinstance(entry.get("file"), str)
                    or not entry["file"].startswith(SOURCE_DIR + "/")
                    or not _pos_int(entry.get("line"))
                    or not isinstance(entry.get("text"), str) or DIRECTIVE not in entry["text"]):
                raise ev.EvidenceError(f"an entry is not a line holding {DIRECTIVE} under "
                                       f"{SOURCE_DIR}/: {json.dumps(entry, sort_keys=True)[:160]}")
            if where in seen:
                raise ev.EvidenceError(f"{where[0]}:{where[1]} is listed twice")
            seen.add(where)
        if sorted(set(files)) != sorted({e["file"] for e in found}) or len(set(files)) != len(files):
            raise ev.EvidenceError("files does not name each file the entries are in, once")
        return found

    found = c.parse("annotations.recorded", listed)
    if found is None:
        return
    count = data.get("annotations")
    c.add("annotations.count", type(count) is int and count == len(found),
          f"annotations says {count!r}, and the list holds {len(found)} line(s)")
    files = sorted({e["file"] for e in found})
    c.note("scribble_annotations", {"annotations": len(found), "files": files})
    if found:
        sample = ", ".join(f"{e['file']}:{e['line']}" for e in found[:4])
        c.add("annotations.unchecked", False,
              f"{len(found)} {DIRECTIVE} annotation(s) in {len(files)} file(s) went unrun: the "
              f"pipeline checks properties as test_Proof* tests ({sample})",
              blocking=False)


def _format_finding(f: dict) -> str:
    loc = f"{f['file']}:{f['lines']}" if f.get("lines") else (f.get("file") or "?")
    return f"{f['engine']}/{f['check']} ({f['severity']}) at {loc}"


def evaluate(c: Collector, run: ev.Run) -> None:
    sa = load("sarif-aggregator")

    slither_raw = c.text(SLITHER_REPORT)
    slither_findings = (
        c.parse("slither.report", lambda: sa.parse_slither_text(slither_raw, SLITHER_REPORT))
        if slither_raw is not None else None
    )

    solhint_raw = c.text(SOLHINT_REPORT)
    solhint_findings = (
        c.parse("solhint.report", lambda: sa.parse_solhint_text(solhint_raw, SOLHINT_REPORT))
        if solhint_raw is not None else None
    )

    directives_obj = c.json(SOLHINT_DIRECTIVES)
    expected_paths: set[str] | None = None
    if directives_obj is not None and c.is_dict("solhint.directives.shape", directives_obj):
        checked = c.parse("solhint.directives", lambda: _validate_directives(directives_obj))
        if checked is not None:
            expected_paths, directives, files_copied = checked
            c.note("solhint_directives", {
                "files_copied": files_copied,
                "files_rewritten": directives_obj["files_rewritten"],
                "directives": len(directives),
            })
            if directives:
                sample = ", ".join(f"{d['file']}:{d['line']}" for d in directives[:4])
                c.add("solhint.directives_found", False,
                      f"{len(directives)} solhint directive(s) made inert in checkout sources: {sample}",
                      blocking=False)

    if expected_paths is not None and solhint_findings is not None:
        unlisted = sorted({f["file"] for f in solhint_findings if f["file"] not in expected_paths})
        c.add("solhint.files_match", not unlisted,
              f"{SOLHINT_REPORT} names file(s) absent from {SOLHINT_DIRECTIVES}: {', '.join(unlisted[:4])}")

    _annotations(c, run)

    entries = governance.load_suppressions(c, run)
    if entries is None:
        valid_entries, ratified = [], False
    else:
        valid_entries = entries
        ratified = governance.ratified(c, run, valid_entries)

    if slither_findings is None or solhint_findings is None:
        return

    all_findings = list(slither_findings) + list(solhint_findings)
    suppressed, unsuppressed = [], []
    for f in all_findings:
        covered = ratified and any(
            governance.covers(
                e,
                tool=f["engine"],
                finding_id=f["check"],
                file=f["file"],
                function=f.get("function") or None,
                line_range=f["lines"] or None,
            )
            for e in valid_entries
        )
        if covered:
            suppressed.append(f)
        else:
            unsuppressed.append(f)

    unsup_counts = {s: 0 for s in SEVERITIES}
    for f in unsuppressed:
        unsup_counts[f["severity"]] = unsup_counts.get(f["severity"], 0) + 1

    blocking_open = [f for f in unsuppressed if f["severity"] in BLOCKING]
    by_sev = ", ".join(f"{s}={unsup_counts[s]}" for s in BLOCKING if unsup_counts[s])
    c.add(
        "static.unsuppressed",
        not blocking_open,
        f"{len(blocking_open)} unsuppressed blocking finding(s) ({by_sev}): "
        + "; ".join(_format_finding(f) for f in blocking_open[:4]),
    )

    c.note("engines", {
        "slither": {"findings": len(slither_findings)},
        "solhint": {"findings": len(solhint_findings)},
    })
    c.note("totals", {
        "total": len(all_findings),
        "suppressed": len(suppressed),
        "unsuppressed": unsup_counts,
    })
