"""Render AUDIT_REPORT.md draft from the gate ledger (Stage 14 finalizes)."""
from __future__ import annotations

import json
from pathlib import Path

from . import governance, ledger, spec


def _suppressions_table(eng_dir: Path) -> str:
    new_path = eng_dir / governance.SUPPRESSIONS
    old_path = eng_dir / governance.LEGACY_SUPPRESSIONS
    if new_path.is_file() and old_path.is_file():
        return f"_Conflict: both {governance.SUPPRESSIONS} and {governance.LEGACY_SUPPRESSIONS} exist._\n"
    supp_path = new_path if new_path.is_file() else old_path
    if not supp_path.is_file():
        return "_No suppressions file present._\n"
    try:
        entries = json.loads(supp_path.read_text())
    except ValueError as exc:
        return f"_Unparseable suppressions file: {exc}_\n"
    if not isinstance(entries, list) or not entries:
        return "_No active suppressions._\n"
    rows = ["| Tool | Rule ID | File:Lines | Justification | Reviewer | Commit |",
            "|---|---|---|---|---|---|"]
    for e in entries:
        if not isinstance(e, dict):
            continue
        csha = e.get("commit") or e.get("git_commit_hash") or "?"
        loc = e.get("line_range") or e.get("function") or e.get("package") or "?"
        rows.append(
            f"| {e.get('tool', '?')} | {e.get('finding_id', '?')} "
            f"| {e.get('file', '?')}:{loc} "
            f"| {str(e.get('justification', '?'))[:60]} "
            f"| {e.get('reviewer', '?')} | {str(csha)[:12]} |"
        )
    return "\n".join(rows) + "\n"


def _triage_lines(verdict: dict | None) -> list[str]:
    """What Stage 13's gate said of the agent's triage, in its own words: which AiWrangler
    gates checked it, or that it was not checked. Nothing when Stage 13 has no verdict or
    its verdict carries none."""
    said = ((verdict or {}).get("details") or {}).get("aiwrangler_acks") if isinstance(verdict, dict) else None
    statement = said.get("statement") if isinstance(said, dict) else None
    return ["## The agent's triage", "", statement, ""] if statement else []


def render_draft(eng_dir: Path) -> Path:
    led = ledger.load(eng_dir)
    overall, _ = ledger.rollup_with_reasons(led)
    meta = json.loads((eng_dir / "engagement.json").read_text())
    commit = meta["target"]["commit"]
    lines = [
        f"# AUDIT_REPORT.md (UNSIGNED DRAFT | commit `{commit}`)",
        "",
        "## Executive Summary & Target Commit",
        "",
        f"- Engagement: `{meta['name']}`",
        f"- Target: `{meta['target']['repo']}` @ `{commit}`",
        f"- Pipeline: {meta.get('spec_version', spec.load_spec()['version'])} (fail-closed, dual-cadence)",
        f"- Overall: PR tier **{overall['pr_commit_tier']}**, "
        f"Release tier **{overall['release_gate_tier']}**",
        "- Attestation status: UNSIGNED draft (finalized by Stage 14 and `hacvsp sign bundle`)",
        "",
        "## Verification Methodology & Stage-by-Stage Results",
        "",
        "| # | Stage | Cadence | Verdict | Failures |",
        "|---|---|---|---|---|",
    ]
    for s in spec.stages():
        v = ledger.latest(led, s["order"])
        dec = v["decision"] if v else "PENDING"
        fails = "; ".join(v.get("failures", []))[:80] if v else ""
        lines.append(f"| {s['order']} | {s['stage']} | {s['cadence']} | {dec} | {fails} |")
    lines.append("")
    lines += _triage_lines(ledger.latest(led, 13))
    lines += [
        "## Active Suppressions & Exceptions Inventory",
        "",
        _suppressions_table(eng_dir),
        "## Coverage Exceptions Audit",
        "",
        "_Populated from governance/EXCEPTIONS.json at Stage 14._",
        "",
        "## On-Chain Deployment & Bytecode Verification Mapping",
        "",
        "_Populated at Stage 14 (Sourcify/explorer exact-match results)._",
        "",
    ]
    out = eng_dir / "review" / "AUDIT_REPORT.draft.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines))
    return out
