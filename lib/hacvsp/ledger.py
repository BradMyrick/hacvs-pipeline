"""GATE_LEDGER.json: append-only verdicts, supersede records, and cadence rollup.

Fail-closed rules:
  * verdicts and supersede records are append-only (history is never rewritten);
  * `latest(led, stage)` reads only verdicts appended after the latest `superseded`
    record, so a `repin` immediately resets prior-commit verdicts;
  * decisions are GO, NO_GO, and DRY_RUN; rollup states are GO, NO_GO, PENDING, DRY_RUN;
  * a cadence rolls up to GO only when every stage's latest verdict is GO AND all of
    them share one non-empty commit, one non-empty tools_image_digest, and one
    non-empty profile. Any mismatch rolls up to NO_GO.
"""
from __future__ import annotations

import datetime
import json
import subprocess
from pathlib import Path

from . import spec

LEDGER_NAME = "GATE_LEDGER.json"
DECISIONS = ("GO", "NO_GO", "DRY_RUN")
CADENCES = ("pr_commit_tier", "release_gate_tier")


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def ledger_path(eng_dir: Path) -> Path:
    return Path(eng_dir) / LEDGER_NAME


def load(eng_dir: Path) -> dict:
    p = ledger_path(eng_dir)
    if not p.exists():
        return {
            "spec_version": spec.load_spec()["version"],
            "verdicts": [],
            "overall": {"pr_commit_tier": "PENDING", "release_gate_tier": "PENDING"},
            "rollup_reasons": {},
        }
    return json.loads(p.read_text())


def _active_entries(led: dict) -> list[dict]:
    """Entries after the latest `superseded` record."""
    entries = led.get("verdicts") or []
    cut = -1
    for i, entry in enumerate(entries):
        if isinstance(entry, dict) and entry.get("kind") == "superseded":
            cut = i
    return [e for e in entries[cut + 1:] if isinstance(e, dict) and e.get("kind") != "superseded"]


def latest(led: dict, stage: int) -> dict | None:
    hits = [v for v in _active_entries(led) if v.get("stage") == stage]
    return hits[-1] if hits else None


def latest_map(led: dict) -> dict[int, dict]:
    out: dict[int, dict] = {}
    for v in _active_entries(led):
        stage = v.get("stage")
        if isinstance(stage, int):
            out[stage] = v
    return out


def stage_history(led: dict, stage: int) -> list[dict]:
    """All verdict entries for one stage across the full ledger history."""
    return [
        v for v in (led.get("verdicts") or [])
        if isinstance(v, dict) and v.get("kind") != "superseded" and v.get("stage") == stage
    ]


def _tier_rollup(led: dict, cadence: str) -> tuple[str, str]:
    orders = spec.cadence_stages(cadence)
    verdicts = [latest(led, n) for n in orders]
    if any(v is None for v in verdicts):
        return "PENDING", ""
    decisions = [v.get("decision") for v in verdicts]
    if any(d == "NO_GO" or d not in DECISIONS for d in decisions):
        return "NO_GO", ""
    if any(d == "DRY_RUN" for d in decisions):
        return "DRY_RUN", "at least one stage in tier is DRY_RUN"

    commits = {v.get("commit") for v in verdicts}
    if len(commits) != 1 or not next(iter(commits)):
        return "NO_GO", f"mixed or missing commits across {cadence}: {sorted(str(c) for c in commits)}"

    digests = {(v.get("toolchain") or {}).get("tools_image_digest") for v in verdicts}
    if len(digests) != 1 or not next(iter(digests)):
        return "NO_GO", f"mixed or missing tools_image_digest across {cadence}"

    profiles = {v.get("profile") for v in verdicts}
    if len(profiles) != 1 or not next(iter(profiles)):
        return "NO_GO", f"mixed or missing profiles across {cadence}: {sorted(str(p) for p in profiles)}"

    return "GO", ""


def rollup_with_reasons(led: dict) -> tuple[dict, dict]:
    overall: dict[str, str] = {}
    reasons: dict[str, str] = {}
    for cadence in CADENCES:
        state, reason = _tier_rollup(led, cadence)
        overall[cadence] = state
        if reason:
            reasons[cadence] = reason
    return overall, reasons


def rollup(led: dict) -> dict:
    return rollup_with_reasons(led)[0]


def append(eng_dir: Path, record: dict) -> dict:
    led = load(eng_dir)
    led["spec_version"] = spec.load_spec()["version"]
    record = dict(record)
    record.setdefault("timestamp", _now())
    led.setdefault("verdicts", []).append(record)
    overall, reasons = rollup_with_reasons(led)
    led["overall"] = overall
    led["rollup_reasons"] = reasons
    ledger_path(eng_dir).write_text(json.dumps(led, indent=2) + "\n")
    return led


def supersede(eng_dir: Path, previous_commit: str | None, new_commit: str) -> dict:
    """Append a `superseded` record when repinning to a new commit. History is never
    rewritten; `latest()` ignores verdicts appended before this record."""
    return append(eng_dir, {
        "kind": "superseded",
        "previous_commit": previous_commit,
        "commit": new_commit,
    })


def build_record(eng_dir: Path, stage: int, verdict: dict, *,
                 run_meta: dict | None = None, runner_exit: int | None = None,
                 forced: bool = False) -> dict:
    """Construct a fully bound ledger verdict record for one stage evaluation."""
    s = spec.stage_by_order(stage)
    rm = run_meta or {}
    target_meta = rm.get("target") if isinstance(rm.get("target"), dict) else {}
    commit = target_meta.get("commit") or target_commit(eng_dir)
    toolchain = rm.get("toolchain") or (verdict.get("details") or {}).get("toolchain") or {}
    details = verdict.get("details") or {}
    signatures = {
        k[len("signer:"):]: v
        for k, v in details.items()
        if isinstance(k, str) and k.startswith("signer:")
    }
    exit_code = runner_exit if runner_exit is not None else rm.get("runner_exit")
    record = {
        "stage": stage,
        "stage_name": s["stage"],
        "cadence": s["cadence"],
        "decision": verdict["decision"],
        "run_id": verdict.get("run_id") or rm.get("run_id"),
        "commit": commit,
        "tree_clean": {
            "before": target_meta.get("tree_clean_before"),
            "after": rm.get("tree_clean_after"),
        },
        "toolchain": toolchain,
        "profile": rm.get("profile") or "audit",
        "mode": rm.get("mode") or "enforce",
        "params": rm.get("params") or {},
        "runner": {"status": rm.get("status"), "exit": exit_code},
        "runner_exit": exit_code,
        "signatures": signatures,
        "criteria": s.get("gate", {}).get("criteria"),
        "failures": list(verdict.get("failures", [])),
        "warnings": list(verdict.get("warnings", [])),
        "evidence": list(verdict.get("evidence", [])),
        "details": details,
        "checks": list(verdict.get("checks", [])),
        "dry_run": list(verdict.get("dry_run", [])),
        "forced": bool(forced),
    }
    if runner_exit is not None and runner_exit != 0:
        msg = f"runner exit code {runner_exit}"
        if msg not in record["failures"]:
            record["failures"].append(msg)
        record["decision"] = "NO_GO"
    return record


def target_commit(eng_dir: Path) -> str:
    eng_json = Path(eng_dir) / "engagement.json"
    if eng_json.is_file():
        try:
            pinned = (json.loads(eng_json.read_text()).get("target") or {}).get("commit")
            if isinstance(pinned, str) and pinned.strip():
                return pinned.strip()
        except ValueError:
            pass
    try:
        return subprocess.run(
            ["git", "-C", str(Path(eng_dir) / "target"), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
    except Exception:
        return "unknown"


def status_data(eng_dir: Path) -> dict:
    """Structured engagement status from the ledger, for `hacvsp status --json`, UI, and reports."""
    eng_dir = Path(eng_dir)
    led = load(eng_dir)
    overall, reasons = rollup_with_reasons(led)
    stages = []
    for s in spec.stages():
        n = s["order"]
        v = latest(led, n)
        stages.append({
            "stage": n,
            "stage_name": s["stage"],
            "cadence": s["cadence"],
            "decision": v["decision"] if v else "PENDING",
            "run_id": v.get("run_id") if v else None,
            "commit": v.get("commit") if v else None,
            "profile": v.get("profile") if v else None,
            "timestamp": v.get("timestamp") if v else None,
            "failures": v.get("failures", []) if v else [],
            "warnings": v.get("warnings", []) if v else [],
            "dry_run": v.get("dry_run", []) if v else [],
        })
    return {
        "engagement": eng_dir.name,
        "commit": target_commit(eng_dir),
        "spec_version": led.get("spec_version", spec.load_spec()["version"]),
        "overall": overall,
        "rollup_reasons": reasons,
        "stages": stages,
    }


def render_table(led: dict) -> str:
    overall, reasons = rollup_with_reasons(led)
    rows = []
    for s in spec.stages():
        n = s["order"]
        v = latest(led, n)
        decision = v["decision"] if v else "--"
        ts = v.get("timestamp", "")[:16] if v else ""
        note = ""
        if v and v["decision"] == "NO_GO":
            fails = v.get("failures") or v.get("details", {}).get("failures") or []
            note = "; ".join(fails)[:80]
        elif v and v["decision"] == "DRY_RUN":
            dry = v.get("dry_run") or []
            note = "; ".join(dry)[:80]
        rows.append(f"{n:>2}  {decision:<7} {ts:<16} {s['stage'][:52]:<52} {note}")
    lines = [
        "================================================================",
        " HACVSP GATE LEDGER: verdicts (latest authoritative)",
        "================================================================",
        *rows,
        "----------------------------------------------------------------",
        f" PR tier:      {overall.get('pr_commit_tier', 'PENDING')}"
        + (f" ({reasons['pr_commit_tier']})" if "pr_commit_tier" in reasons else ""),
        f" RELEASE tier: {overall.get('release_gate_tier', 'PENDING')}"
        + (f" ({reasons['release_gate_tier']})" if "release_gate_tier" in reasons else ""),
        "================================================================",
    ]
    return "\n".join(lines)
