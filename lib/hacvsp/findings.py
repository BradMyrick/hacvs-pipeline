"""The findings of an engagement, from its sealed runs: the inbox and the register.

Until 2026-12-18 `hacvsp findings` read the fixed-path files of v0.1.0
(`artifacts/static-analysis-summary.json` and the like), which no engagement has held
since evidence became run-scoped. It showed nothing for static analysis, mutation or
Mythril, and the dashboard with it.

This is one reader for all of it. For each stage that reports findings (3, 4, 9, 11 and
12) it follows the ledger to each verdict's sealed run and reads that run through the
seal, with the readers the gates use (mythril.parse_report, smtchecker.parse_output,
hevm.parse_report, handoff), so the register and the verdicts read the same files the
same way. Stage 7 seals no summary, since its gate recomputes from the lcov, so it lists
none.

A row's status:

  open     nothing in governance/ names it
  entered  governance/suppressions.json or governance/EXCEPTIONS.json names it, by the
           match the stage's gate uses. Whether the auditor ratified that is Stage 13's
           question (`hacvsp pending` lists it), not this file's.
  fixed    seen in an earlier run and absent from the latest: `first_seen` and
           `last_seen` name the commits and runs, and `after` names the latest
  stale    the stage's latest verdict is for another commit than the pinned one
  error    the latest run's evidence cannot be read
  incomplete  earlier runs of the stage cannot be read, so the register's history is
           not whole (one row a stage, naming them); what stands is the latest run's

An id is stable across commits where the tools let it be: a mutant's own id, a finding's
tool, check, file and function, a Mythril issue's SWC, file, contract, function and line.
`hacvsp findings` is the open rows; `hacvsp register` is all of them.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import engagement as eng_mod
from . import evidence as ev
from . import governance, handoff, hevm, mythril, smtchecker, solast
from . import ledger as ledger_mod
from .evidence import EvidenceError

OPEN, ENTERED, FIXED, STALE, ERROR = "open", "entered", "fixed", "stale", "error"
INCOMPLETE = "incomplete"
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "warning": 4}
STAGES = (3, 4, 9, 11, 12)
SMT_TOOL, MYTHRIL_TOOL = "solc-smtchecker", "mythril"
ROW_KEYS = ("kind", "tool", "severity", "title", "where", "detail", "suppress_fields", "entered", "core")


def _severity(value) -> str:
    return str(value or "info").strip().lower()


def _row(id: str, kind: str, tool: str, severity: str, title: str, where: str, detail: str,
         fields: dict | None, entered: bool, core: bool | None = None) -> dict:
    return {"id": id, "kind": kind, "tool": tool, "severity": severity, "title": title,
            "where": where, "detail": detail, "suppress_fields": fields, "entered": bool(entered),
            "core": core}


def _entries(eng_dir: Path, rel: str, kind: str | None) -> list[dict]:
    """The valid entries of one governance file for the pinned commit, by kind."""
    commit = (eng_mod.load_meta(eng_dir).get("target") or {}).get("commit") or ""
    path = Path(eng_dir) / rel
    if not path.is_file():
        return []
    try:
        entries = json.loads(path.read_text())
    except ValueError as exc:
        raise EvidenceError(f"{rel} is not JSON ({exc}), so what it names cannot be said") from exc
    if not isinstance(entries, list):
        raise EvidenceError(f"{rel} is not a list of entries, so what it names cannot be said")

    def valid(entry: dict) -> bool:
        if rel == governance.SUPPRESSIONS:
            return governance._valid(entry, commit) is None
        return governance._valid_exception(entry, commit) is None

    if not all(isinstance(e, dict) for e in entries):
        raise EvidenceError(f"{rel} is not a list of entries, so what it names cannot be said")
    return [e for e in entries if (kind is None or e.get("kind") == kind) and valid(e)]


def _static(run: ev.Run, suppressions: list[dict]) -> list[dict]:
    """Stage 3: every finding of the summary, each entered when the runner suppressed it
    or a valid suppression of the pinned commit names it, by the gate's own match. The
    auditor may enter one after the run, and the gate judges the finding again."""
    summary = run.json("static-analysis-summary.json")
    if not isinstance(summary, dict) or not all(isinstance(summary.get(k), list)
                                               for k in ("suppressed_findings", "unsuppressed_findings")):
        raise EvidenceError("static-analysis-summary.json does not list its findings and its suppressed "
                            "findings, so what Stage 3 found cannot be said")
    rows = []
    for listed, runner_suppressed in (("suppressed_findings", True), ("unsuppressed_findings", False)):
        for f in summary.get(listed) or []:
            entered = runner_suppressed or any(
                governance.covers(e, tool=f["engine"], finding_id=f["check"], file=f["file"],
                                  function=f.get("function") or None, line_range=f.get("lines") or None)
                for e in suppressions)
            rows.append(_row(
                f"{f['engine']}:{f['check']}:{f['file']}:{f.get('function') or f.get('lines')}",
                "static", f["engine"], _severity(f["severity"]), f"{f['engine']}/{f['check']}",
                f"{f['file']}:{f.get('lines') or '-'}", str(f.get("description") or "")[:160],
                {"tool": f["engine"], "finding_id": f["check"], "file": f["file"],
                 "function": f.get("function") or None, "line_range": f.get("lines") or None},
                entered))
    return rows


def _events(run: ev.Run, suppressions: list[dict]) -> list[dict]:
    """Stage 4, from the record the gate held to the audit. A run that sealed none, as
    before the record existed, is said: it is not a stage that found nothing."""
    record = run.json(handoff.FILE) if run.has(handoff.FILE) else None
    if not isinstance(record, dict) or not isinstance(record.get("findings"), list):
        raise EvidenceError(f"{handoff.FILE}: this run sealed none, so what Stage 4 handed to "
                            "triage is unknown: run Stage 4 again")
    rows = []
    for f in record["findings"]:
        if not isinstance(f, dict) or not all(k in f for k in ("id", "kind", "file", "contract", "function")):
            raise EvidenceError(f"{handoff.FILE}: a finding of the record is not whole ({str(f)[:60]}), "
                                "so what Stage 4 handed to triage is unknown")
        missing = f["kind"] == "missing-event"
        entered = any(governance.covers(e, tool=handoff.TOOL, finding_id=f["kind"], file=f["file"],
                                        function=f["function"]) for e in suppressions)
        rows.append(_row(f["id"], "event", handoff.TOOL, "high" if missing else "medium",
                         "state changed without an event" if missing
                         else f"event {f.get('event')} without an indexed identity topic",
                         f"{f['file']}:{f['function']}", f["contract"],
                         {"tool": handoff.TOOL, "finding_id": f["kind"], "file": f["file"],
                          "function": f["function"]}, entered))
    return rows


def _mutants(run: ev.Run, details: dict, exceptions: list[dict]) -> list[dict]:
    """Stage 9: every surviving mutant. One needs an exception only in a core contract
    (`core` says which), but every survivor is listed."""
    report = run.json("mutation-report.json")
    if not isinstance(report, dict) or not isinstance(report.get("survivors"), list):
        raise EvidenceError("mutation-report.json does not list its survivors, so what survived cannot be said")
    core = [solast.normalize(f) for f in ((details.get("mutation") or {}).get("core_files") or [])]
    rows = []
    for s in report.get("survivors") or []:
        entered = any(str(e.get("finding_id")) == str(s["id"]) and e.get("file") == s["file"] for e in exceptions)
        core_mutant = solast.normalize(s["file"]) in core  # the gate requires these triaged
        rows.append(_row(
            f"mutant:{s['id']}", "mutation-survivor", "forge-mutate", "high" if core_mutant else "low",
            f"{s.get('op', '?')} (mutant #{s['id']})", f"{s['file']}:{s.get('loc', '')}",
            f"{s.get('from', '')} -> {s.get('to', '')}", None, entered, core_mutant))
    return rows


def _symbolic(run: ev.Run, details: dict, suppressions: list[dict], exceptions: list[dict]) -> list[dict]:
    """Stage 11: Mythril's issues, the SMTChecker's violations, the proofs hevm failed,
    and the files Mythril could not analyze."""
    rows = []
    for rel in run.names("mythril/"):
        if rel.endswith(".command.json") or rel.endswith("solc-remappings.json"):
            continue
        for i in mythril.parse_report(run.text(rel), rel)["issues"]:
            entered = any(governance.covers(e, tool=MYTHRIL_TOOL, finding_id=i["id"], file=i["file"],
                                            function=i["function"], line_range=str(i["line"]))
                          for e in suppressions)
            rows.append(_row(
                f"mythril:{i['id']}:{i['file']}:{i['contract']}.{i['function']}:{i['line']}",
                "mythril", MYTHRIL_TOOL, _severity(i["severity"]), f"{i['id']} in {i['contract']}.{i['function']}",
                f"{i['file']}:{i['line']}", str(i.get("description") or "")[:160],
                {"tool": MYTHRIL_TOOL, "finding_id": i["id"], "file": i["file"], "function": i["function"]},
                entered))
    for rel in run.names("smt/"):
        if not rel.endswith(".out.json"):
            continue
        for v in smtchecker.parse_output(run.text(rel), rel)["violations"]:
            finding_id = f"{v['engine']}: {v['what']}"
            entered = any(governance.covers(e, tool=SMT_TOOL, finding_id=finding_id, file=v["file"])
                          for e in suppressions)
            where = f"{v['file']}:{v['line']}" if v.get("line") else v["file"]
            rows.append(_row(f"smt:{v['engine']}:{v['what']}:{where}", "smtchecker", SMT_TOOL, "high",
                             finding_id, where, str(v.get("message") or "")[:160],
                             {"tool": SMT_TOOL, "finding_id": finding_id, "file": v["file"]}, entered))
    report = hevm.parse_report(run.text("hevm-report.txt") if run.has("hevm-report.txt") else "",
                               "hevm report")
    for name in report["failed"]:
        rows.append(_row(f"hevm:{name}", "hevm", "hevm", "high", f"proof failed: {name}", name, "", None, False))
    for file in (details.get("mythril") or {}).get("not_analyzed") or []:
        entered = any(e.get("finding_id") == file and e.get("file") == file for e in exceptions)
        rows.append(_row(f"mythril-unanalyzed:{file}", "mythril", MYTHRIL_TOOL, "high",
                         "Mythril could not analyze this file", file, "", None, entered))
    return rows


def _proofs(details: dict) -> list[dict]:
    """Stage 12, from the verdict's own lists: what Kontrol did not pass."""
    rows = []
    for kind in ("failed", "errored", "timed_out"):
        for name in (details.get("kontrol") or {}).get(kind) or []:
            rows.append(_row(f"kontrol:{name}", "kontrol", "kontrol", "high",
                             f"proof {kind.replace('_', ' ')}: {name}", name, "", None, False))
    return rows


def _rows(run: ev.Run, stage: int, details: dict, files: dict) -> list[dict]:
    if stage == 3:
        return _static(run, files["suppressions"])
    if stage == 4:
        return _events(run, files["suppressions"])
    if stage == 9:
        return _mutants(run, details, files["mutation"])
    if stage == 11:
        return _symbolic(run, details, files["suppressions"], files["analysis"])
    return _proofs(details)


def _read(eng_dir: Path, stage: int, run_id: str, details: dict, files: dict) -> list[dict]:
    """One sealed run's findings, read only if the seal holds."""
    run = ev.open_run(eng_dir, stage, run_id)
    broken = run.verify_seal()
    if broken:
        raise EvidenceError(f"{run_id}: the seal does not hold ({'; '.join(broken[:3])})")
    return _rows(run, stage, details, files)


def register(eng_dir: Path) -> list[dict]:
    """Every finding the engagement's sealed runs hold, with its status."""
    eng_dir = Path(eng_dir)
    pinned = (eng_mod.load_meta(eng_dir).get("target") or {}).get("commit") or ""
    files = {"suppressions": _entries(eng_dir, governance.SUPPRESSIONS, None),
             "mutation": _entries(eng_dir, governance.EXCEPTIONS, "mutation"),
             "analysis": _entries(eng_dir, governance.EXCEPTIONS, "analysis")}
    led = ledger_mod.load(eng_dir)
    rows: dict[str, dict] = {}
    for stage in STAGES:
        history = [v for v in ledger_mod.stage_history(led, stage) if v.get("run_id")]
        if not history:
            continue
        latest = history[-1]
        at_latest = {"commit": latest.get("commit"), "run_id": latest["run_id"]}
        latest_ok = True
        unreadable: list[str] = []
        for n, v in enumerate(history):  # oldest first, so first_seen is the oldest
            at = {"commit": v.get("commit"), "run_id": v["run_id"]}
            try:
                found = _read(eng_dir, stage, v["run_id"], v.get("details") or {}, files)
            except EvidenceError as exc:
                if n == len(history) - 1:
                    latest_ok = False
                    rows[f"stage-{stage}:evidence"] = {
                        **_row(f"stage-{stage}:evidence", "evidence", f"stage {stage}", "high",
                               "the latest run's evidence cannot be read", v["run_id"], str(exc), None, False),
                        "stage": stage, "status": ERROR, "first_seen": at, "last_seen": at,
                        "seen": [at], "commit": at["commit"], "run_id": v["run_id"]}
                else:
                    # Said once a stage, below: a run that cannot be read leaves the
                    # history incomplete, and an empty result is not a pass.
                    unreadable.append(f"{v['run_id']} ({str(exc)[:80]})")
                continue
            for row in found:
                rec = rows.setdefault(row["id"], {**row, "stage": stage, "first_seen": at, "seen": []})
                rec.update({key: row[key] for key in ROW_KEYS})
                rec["seen"].append(at)
        if unreadable:
            rows[f"stage-{stage}:history"] = {
                **_row(f"stage-{stage}:history", "evidence", f"stage {stage}", "info",
                       "earlier runs cannot be read, so the register's history is not whole",
                       ", ".join(u.split(" (")[0] for u in unreadable), "\n".join(unreadable), None, False),
                "stage": stage, "status": INCOMPLETE, "first_seen": at_latest, "last_seen": at_latest,
                "seen": [], "commit": at_latest["commit"], "run_id": at_latest["run_id"]}
        for rec in [r for r in rows.values() if r["stage"] == stage and r["kind"] != "evidence"]:
            rec["first_seen"], rec["last_seen"] = rec["seen"][0], rec["seen"][-1]
            if rec["last_seen"]["run_id"] == latest["run_id"]:
                rec["status"] = ENTERED if rec["entered"] else OPEN
                rec["commit"], rec["run_id"] = at_latest["commit"], at_latest["run_id"]
                if rec["commit"] != pinned:
                    rec["status"] = STALE
            elif latest_ok:
                rec["status"] = FIXED
                rec["after"] = at_latest
            else:
                rec["status"] = ERROR
                rec["detail"] = "the stage's latest run cannot be read, so whether this is still there is unknown"
    out = list(rows.values())
    out.sort(key=lambda r: (r["stage"], ORDER.get(r["severity"], 9), r["id"]))
    return out


def inbox(eng_dir: Path) -> list[dict]:
    """What needs a hand: the open rows, and any the register cannot vouch for."""
    rows = [r for r in register(eng_dir) if r["status"] in (OPEN, ERROR, STALE)]
    rows.sort(key=lambda r: (ORDER.get(r["severity"], 9), r["stage"], r["id"]))
    return rows


def line(row: dict) -> str:
    """One row of the register, in a line."""
    seen = f"seen {str(row['first_seen']['commit'])[:8]}" if row.get("first_seen") else ""
    why = " ".join(str(row["detail"]).split())[:100]  # one line, whatever the tool wrote
    after = f", gone by {str(row['after']['commit'])[:8]}" if row.get("after") else ""
    return (f"[{row['status']:<7}] stage {row['stage']:<2} {row['severity']:<8} {row['id']:<48} "
            f"{row['title']:<40} {row['where']:<28} {seen}{after} {why}".rstrip())
