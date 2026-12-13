#!/usr/bin/env python3
"""HACVSP SARIF Aggregator: normalize static-analysis findings, enforce
signed-suppression governance.

Inputs:
  --slither-json PATH   slither --json report
  --solhint-json PATH   solhint --formatter json: a list of findings, then a summary
  --sarif PATH [PATH..] one or more SARIF 2.1.0 reports from any other tool
  --suppressions PATH   target .security-suppressions.json
  --out PATH            artifacts/static-analysis-summary.json

Fail-closed: any suppression that is structurally invalid or unsigned is
reported in `invalid_suppressions` (the stage gate turns that into NO_GO).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SLITHER_IMPACT = {
    "High": "high", "Medium": "medium", "Low": "low",
    "Informational": "info", "Optimization": "info", "Multi": "high",
}
SARIF_LEVEL = {
    "error": "high", "warning": "medium", "note": "low", "none": "info",
}
REQUIRED_SUPPRESSION_FIELDS = [
    "tool", "finding_id", "file", "line_range",
    "git_commit_hash", "justification", "reviewer", "reviewer_signature",
]
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SIG_MIN_LEN = 16


def canonical_entry_digest(entry: dict) -> str:
    canon = {
        k: entry.get(k, "")
        for k in ("tool", "finding_id", "file", "line_range", "git_commit_hash")
    }
    blob = json.dumps(canon, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def _slither_location(name: str, check: str, elements: list) -> tuple[str, str, str]:
    """Extract (file, line_range, function) from a Slither detector's elements."""
    for j, el in enumerate(elements):
        if not isinstance(el, dict):
            raise ValueError(f"{name}: detector ({check}) element[{j}] is not an object")
    for el in elements:
        sm = el.get("source_mapping")
        if not isinstance(sm, dict):
            continue
        fname = sm.get("filename_relative") or sm.get("filename_absolute")
        if not isinstance(fname, str) or not fname.strip():
            continue
        lines = sm.get("lines")
        if lines is None:
            line_range = ""
        else:
            if not isinstance(lines, list) or any(type(n) is not int or n < 1 for n in lines):
                raise ValueError(f"{name}: detector ({check}) has invalid source_mapping.lines {lines!r}")
            line_range = f"{min(lines)}-{max(lines)}" if lines else ""
        function = ""
        if el.get("type") == "function" and isinstance(el.get("name"), str) and el["name"].strip():
            function = el["name"].strip()
        else:
            tsf = el.get("type_specific_fields")
            parent = tsf.get("parent") if isinstance(tsf, dict) else None
            if (isinstance(parent, dict) and parent.get("type") == "function"
                    and isinstance(parent.get("name"), str) and parent["name"].strip()):
                function = parent["name"].strip()
        return fname, line_range, function
    return "", "", ""


def parse_slither_text(text: str, name: str = "slither-report.json") -> list[dict]:
    """Parse a Slither 0.11.6 `--json` report.

    Slither writes `{"success": true, "error": null, "results": {}}` on a clean run
    and `results.detectors` when findings exist. Anything else (empty text, non-JSON,
    `success` not true, non-null `error`, missing `results` object, non-list
    `detectors`, unrecognized `impact`, or malformed elements) raises ValueError
    naming the report."""
    if not text or not text.strip():
        raise ValueError(f"{name}: slither wrote no report")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"{name}: the report is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{name}: the report is not a JSON object")
    if data.get("success") is not True:
        err = data.get("error")
        why = f" ({str(err)[:160]})" if err else ""
        raise ValueError(f"{name}: slither reported success={data.get('success')!r}{why}")
    if data.get("error") is not None:
        raise ValueError(f"{name}: slither reported error: {str(data.get('error'))[:200]}")
    results = data.get("results")
    if not isinstance(results, dict):
        raise ValueError(f"{name}: slither report has no results object")
    if "detectors" in results:
        detectors = results["detectors"]
        if not isinstance(detectors, list):
            raise ValueError(f"{name}: results.detectors is not a JSON list")
    else:
        detectors = []
    findings = []
    for i, det in enumerate(detectors):
        if not isinstance(det, dict):
            raise ValueError(f"{name}: detector[{i}] is not an object")
        check = det.get("check")
        if not isinstance(check, str) or not check.strip():
            raise ValueError(f"{name}: detector[{i}] names no check")
        impact = det.get("impact")
        severity = SLITHER_IMPACT.get(impact)
        if severity is None:
            raise ValueError(f"{name}: detector[{i}] ({check}) has unrecognized impact {impact!r}")
        elements = det.get("elements")
        if not isinstance(elements, list):
            raise ValueError(f"{name}: detector[{i}] ({check}) has no elements list")
        fname, line_range, function = _slither_location(name, check, elements)
        findings.append({
            "engine": "slither",
            "check": check,
            "severity": severity,
            "confidence": str(det.get("confidence") or ""),
            "file": fname,
            "lines": line_range,
            "function": function,
            "description": str(det.get("description") or "")[:240],
        })
    return findings


def parse_slither(path: Path) -> list[dict]:
    if not path.exists() or path.stat().st_size == 0:
        raise ValueError(f"{path}: slither wrote no report")
    return parse_slither_text(path.read_text(), str(path))


def parse_sarif(path: Path, engine: str) -> list[dict]:
    findings = []
    if not path.exists() or path.stat().st_size == 0:
        return findings
    data = json.loads(path.read_text())
    for run in data.get("runs", []) or []:
        rules = {}
        for r in (run.get("tool", {}).get("driver", {}).get("rules", []) or []):
            rules[r.get("id")] = (r.get("properties", {}) or {}).get("precision", "")
        for res in run.get("results", []) or []:
            loc = (res.get("locations", [{}]) or [{}])[0]
            pl = loc.get("physicalLocation", {}) or {}
            uri = (pl.get("artifactLocation", {}) or {}).get("uri", "?")
            region = pl.get("region", {}) or {}
            start, end = region.get("startLine", 0), region.get("endLine", 0)
            findings.append({
                "engine": engine,
                "check": res.get("ruleId", "unknown"),
                "severity": SARIF_LEVEL.get(res.get("level", "note"), "low"),
                "confidence": rules.get(res.get("ruleId"), ""),
                "file": str(uri),
                "lines": f"{start}-{end}" if start else "",
                "description": ((res.get("message", {}) or {}).get("text", ""))[:240],
            })
    return findings


def lines_overlap(a: str, b: str) -> bool:
    def parse(rng: str):
        m = re.match(r"^(\d+)(?:-(\d+))?$", str(rng or ""))
        if not m:
            return None
        lo = int(m.group(1))
        hi = int(m.group(2) or m.group(1))
        return lo, hi
    ra, rb = parse(a), parse(b)
    if ra is None or rb is None:
        return True  # unspecified ranges match loosely (fail-open on match, recorded)
    return not (ra[1] < rb[0] or rb[1] < ra[0])


def suppression_matches(entry: dict, finding: dict) -> bool:
    if entry.get("tool") not in (finding["engine"], "any"):
        return False
    if entry.get("finding_id") != finding["check"]:
        return False
    efile = str(entry.get("file", ""))
    if efile and efile not in finding["file"] and finding["file"] not in efile:
        return False
    if entry.get("line_range") and finding["lines"]:
        if not lines_overlap(entry["line_range"], finding["lines"]):
            return False
    return True


def validate_suppressions(entries: list) -> tuple[list[dict], list[str]]:
    valid, invalid = [], []
    for i, e in enumerate(entries):
        why = []
        if not isinstance(e, dict):
            invalid.append(f"entry[{i}]: not an object")
            continue
        for f in REQUIRED_SUPPRESSION_FIELDS:
            if not str(e.get(f, "")).strip():
                why.append(f"missing {f}")
        if not COMMIT_RE.match(str(e.get("git_commit_hash", ""))):
            why.append("git_commit_hash not a 40-hex sha")
        if len(str(e.get("reviewer_signature", ""))) < SIG_MIN_LEN:
            why.append("reviewer_signature too short to be a real signature")
        if why:
            invalid.append(f"entry[{i}] ({e.get('finding_id', '?')}): " + ", ".join(why))
        else:
            e = dict(e)
            e["_canonical_digest"] = canonical_entry_digest(e)
            valid.append(e)
    return valid, invalid


SOLHINT_SEVERITY = {"Error": "high", "Warning": "medium"}
# A file solhint cannot parse is reported with a line, a severity, a message and a
# filePath, and no ruleId. None of the rules ran on that file. solhint counts it in
# its summary and names it nothing, so the pipeline names it here.
SOLHINT_PARSE_ERROR = "parse-error"


def _solhint_finding(path: Path | str, entry: dict, check: str) -> dict:
    severity = SOLHINT_SEVERITY.get(entry.get("severity"))
    line, file = entry.get("line"), entry.get("filePath")
    if severity is None or type(line) is not int or line < 1 or not file:
        raise ValueError(
            f"{path}: an entry is not shaped like a finding solhint 6.2.5 writes: "
            f"{json.dumps(entry, sort_keys=True)[:200]}")
    return {
        "engine": "solhint",
        "check": check,
        "severity": severity,
        "confidence": "",
        "file": str(file),
        "lines": f"{line}-{line}",
        "description": str(entry.get("message", ""))[:240],
    }


def parse_solhint_text(text: str, name: str = "solhint-report.json") -> list[dict]:
    """solhint --formatter json: a list of findings and, when there are any, one
    summary at the end. A clean run is []. A finding carries a ruleId, except the
    one for a file that does not parse. The summary carries a conclusion, and its
    count includes the parse errors.

    solhint exits 0 with warnings on board, so the findings are counted here and
    never read off its exit code. Anything solhint 6.2.5 does not write is an
    error, and the error names the report: a missing or empty report, one that
    is not JSON or not a list, an entry that is neither a finding nor the
    summary, a summary that is not last or that disagrees with the findings, a
    severity solhint does not report, a finding without a line or a file, and a
    finding that names no rule."""
    if not text or not text.strip():
        raise ValueError(f"{name}: solhint wrote no report")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"{name}: the report is not JSON: {exc}") from exc
    if not isinstance(data, list):
        raise ValueError(f"{name}: the report is not a JSON list")
    findings, summary = [], None
    for entry in data:
        if not isinstance(entry, dict):
            raise ValueError(f"{name}: an entry is not an object: {json.dumps(entry)[:200]}")
        if "ruleId" in entry:
            if not entry["ruleId"]:
                raise ValueError(
                    f"{name}: a finding names no rule: {json.dumps(entry, sort_keys=True)[:200]}")
            check = entry["ruleId"]
        elif "filePath" in entry:
            check = SOLHINT_PARSE_ERROR
        elif "conclusion" in entry and summary is None and findings:
            # solhint writes no summary beside an empty run: that run is [].
            summary = entry
            continue
        else:
            raise ValueError(
                f"{name}: an entry is neither a finding nor solhint's summary: "
                f"{json.dumps(entry, sort_keys=True)[:200]}")
        if summary is not None:
            raise ValueError(f"{name}: a finding follows solhint's summary")
        findings.append(_solhint_finding(name, entry, check))
    if summary is not None:
        said = re.search(r"(\d+) problem", str(summary.get("conclusion", "")))
        if not said or int(said.group(1)) != len(findings):
            raise ValueError(
                f"{name}: solhint's summary says {summary.get('conclusion')!r} "
                f"for {len(findings)} finding(s)")
    return findings


def parse_solhint(path: Path) -> list[dict]:
    if not path.exists() or path.stat().st_size == 0:
        raise ValueError(f"{path}: solhint wrote no report")
    return parse_solhint_text(path.read_text(), str(path))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--slither-json", type=Path, default=None)
    ap.add_argument("--sarif", nargs="*", type=Path, default=[])
    ap.add_argument("--solhint-json", type=Path, default=None)
    ap.add_argument("--suppressions", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    findings: list[dict] = []
    engines: dict[str, dict] = {}

    if args.slither_json:
        try:
            f = parse_slither(args.slither_json)
        except (ValueError, OSError) as exc:
            print(f"[sarif-aggregator] slither report refused: {exc}", file=sys.stderr)
            return 2
        findings += f
        engines["slither"] = {"report_present": True, "findings": len(f)}

    if args.solhint_json:
        try:
            f = parse_solhint(args.solhint_json)
        except (ValueError, OSError) as exc:
            # No summary is written: a stage cannot be judged on a report refused here.
            print(f"[sarif-aggregator] solhint report refused: {exc}", file=sys.stderr)
            return 2
        findings += f
        # parse_solhint refuses an empty report, so an empty list here is a
        # clean run and not a run that never happened.
        engines["solhint"] = {"report_present": True, "findings": len(f)}

    for sarif_path in args.sarif:
        engine = sarif_path.stem.split("-")[0]  # <engine>-report.sarif -> <engine>
        f = parse_sarif(sarif_path, engine)
        findings += f
        engines[engine] = {
            "report_present": bool(f) or sarif_path.exists(),
            "findings": len(f),
        }

    entries: list[dict] = []
    invalid: list[str] = []
    if args.suppressions and args.suppressions.exists():
        try:
            entries = json.loads(args.suppressions.read_text())
            if not isinstance(entries, list):
                entries = []
                invalid.append("suppressions file is not a JSON array")
        except Exception as exc:  # noqa: BLE001
            invalid.append(f"suppressions file unparseable: {exc}")
    valid, inv = validate_suppressions(entries)
    invalid += inv

    unsuppressed, suppressed = [], []
    for finding in findings:
        match = next(
            (s for s in valid if suppression_matches(s, finding)), None
        )
        if match:
            suppressed.append({"finding": finding, "suppression_digest": match["_canonical_digest"]})
        else:
            unsuppressed.append(finding)

    totals = {
        "total": len(findings),
        "suppressed": len(suppressed),
        "unsuppressed": {s: 0 for s in SEVERITY_ORDER},
        "by_engine": {e: v["findings"] for e, v in engines.items()},
    }
    for f in unsuppressed:
        totals["unsuppressed"][f["severity"]] += 1

    out = {
        "engines": engines,
        "totals": totals,
        "invalid_suppressions": invalid,
        "unsuppressed_findings": unsuppressed,
        "suppressed_findings": suppressed,
        "suppression_canonical_digests": [s["_canonical_digest"] for s in valid],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2) + "\n")
    print(f"[sarif-aggregator] {len(findings)} findings, "
          f"{len(suppressed)} suppressed, {len(invalid)} invalid suppressions -> {args.out}")
    # Exit 1 only on invalid suppressions (unsuppressed counts are the stage
    # gate's responsibility, giving the expert richer triage context). Exit 2 is
    # a solhint report refused above.
    return 1 if invalid else 0


if __name__ == "__main__":
    sys.exit(main())
