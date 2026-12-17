"""Engagement insights: the data layer shared by the hacvsp CLI and ui.

New CLI verbs (also used by scripting):
  hacvsp fleet [--json]                    every engagement + tier rollups
  hacvsp findings --engagement S [--json]  the triage inbox, from the sealed runs
  hacvsp pending  --engagement S [--json]  ratification queue for stage 13

The inbox is lib/hacvsp/findings.py: for each stage that reports findings it reads the
latest sealed run through the seal with the readers the gates use, and names what
governance/ has entered. Until 2026-12-18 it read the fixed-path files of v0.1.0 and
showed nothing.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path

from . import evidence
from . import findings
from .evidence import EvidenceError
from . import ledger as ledger_mod
from . import spec

REVIEW_DOCS = ("THREAT_MODEL.md", "SPEC_AUDIT.md", "MANUAL_REVIEW_SIGNOFF.md")


def _mtime(p: Path) -> float:
    return p.stat().st_mtime if p.exists() else 0.0


def _load_json(p: Path):
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except Exception:  # noqa: BLE001
        return None


def _slugs(root: Path) -> list[str]:
    engs = root / "engagements"
    if not engs.exists():
        return []
    return sorted(
        d.name for d in engs.iterdir()
        if d.is_dir() and d.name != "_template" and (d / "engagement.json").exists())


def fleet_data(repo_root: Path | None = None) -> list[dict]:
    root = repo_root or spec.REPO_ROOT
    now = datetime.datetime.now().timestamp()
    out = []
    for slug in _slugs(root):
        edir = root / "engagements" / slug
        meta = _load_json(edir / "engagement.json") or {}
        led = ledger_mod.load(edir)
        verdicts = ledger_mod.latest_map(led)
        last_stage = max(verdicts, default=0)
        last_ts = max(
            [_mtime(edir / "GATE_LEDGER.json")] +
            [_mtime(p) for p in (edir / "logs").glob("stage-*.log")]
        ) if (edir / "logs").exists() else _mtime(edir / "GATE_LEDGER.json")
        logs_active = [
            p.name for p in (edir / "logs").glob("stage-*.log")
            if now - _mtime(p) < 180
        ] if (edir / "logs").exists() else []
        out.append({
            "slug": slug,
            "target": (meta.get("target") or {}).get("repo", "?"),
            "commit": ((meta.get("target") or {}).get("commit") or "?")[:12],
            "pr_tier": led.get("overall", {}).get("pr_commit_tier", "PENDING"),
            "release_tier": led.get("overall", {}).get("release_gate_tier", "PENDING"),
            "stages_go": sum(1 for v in verdicts.values() if v["decision"] == "GO"),
            "stages_nogo": sum(1 for v in verdicts.values() if v["decision"] == "NO_GO"),
            "stages_pending": 14 - len(verdicts),
            "last_stage_run": last_stage,
            "last_activity": datetime.datetime.fromtimestamp(
                last_ts).isoformat(timespec="minutes") if last_ts else "-",
            "active_logs": logs_active,
        })
    return sorted(out, key=lambda e: -_mtime(root / "engagements" / e["slug"] / "GATE_LEDGER.json"))


def findings_data(slug: str, repo_root: Path | None = None) -> list[dict]:
    """The triage inbox: what the engagement's sealed runs hold and nothing in governance
    names (lib/hacvsp/findings.py)."""
    root = repo_root or spec.REPO_ROOT
    return findings.inbox(root / "engagements" / slug)


def pending_data(slug: str, repo_root: Path | None = None) -> dict:
    root = repo_root or spec.REPO_ROOT
    edir = root / "engagements" / slug
    review = edir / "review"
    target = edir / "target"

    docs = {d: (review / d).exists() for d in REVIEW_DOCS}
    led = ledger_mod.load(edir)

    # The digests come from the latest Stage 3 run's summary, where the stage sealed it.
    static = ledger_mod.latest(led, 3)
    if static and static.get("run_id"):
        summary = _load_json(evidence.run_dir(edir, static["run_id"]) / "static-analysis-summary.json")
        if not isinstance(summary, dict) or not isinstance(summary.get("suppression_canonical_digests"), list):
            # Nothing to ratify would be read as nothing pending: an empty result is not a pass.
            raise EvidenceError("static-analysis-summary.json of the latest Stage 3 run cannot be read, "
                                "so what awaits ratification cannot be said")
        digests = summary["suppression_canonical_digests"]
    else:
        digests = []
    signoff_text = ""
    if docs["MANUAL_REVIEW_SIGNOFF.md"]:
        signoff_text = (review / "MANUAL_REVIEW_SIGNOFF.md").read_text()
    unratified = [d[:12] for d in digests if d[:12] not in signoff_text]

    verdicts = {n: v["decision"] for n, v in ledger_mod.latest_map(led).items()}
    stages_1_12_go = all(verdicts.get(n) == "GO" for n in range(1, 13))

    exceptions = {}
    for name in ("COVERAGE_EXCEPTIONS.md", "MUTATION_EXCEPTIONS.md"):
        p = target / name
        text = p.read_text() if p.exists() else ""
        exceptions[name] = {
            "present": p.exists(),
            "signed": "Reviewer-Signature" in text,
        }

    vacuity = (review / "KONTROL_VACUITY.md").exists()

    return {
        "review_docs": docs,
        "unratified_suppression_digests": unratified,
        "suppression_count": len(digests),
        "exceptions": exceptions,
        "kontrol_vacuity_doc": vacuity,
        "stages_1_12_go": stages_1_12_go,
        "signoff_signed": (edir / "signatures" / "signoff.sig").exists(),
    }
