"""The audit report, rendered once.

One renderer writes both reports an engagement has. Stage 14's container assembles
`AUDIT_REPORT.md` into the bundle. `hacvsp report` writes `review/AUDIT_REPORT.draft.md`
at any time from the ledger. Until 2026-12-18 two renderers wrote them, each with its own
tables, and the draft and the final could disagree.

The published report states no status of its own. It is rendered before the signature
exists, and until 2026-12-18 it said "UNSIGNED" for ever inside a signed bundle. It names
where its signature is and what verifies it. The draft says that it is an unsigned draft,
and `hacvsp report` prints the bundle's status as the ledger records it.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import engagement as eng_mod
from . import governance, ledger, spec

DRAFT_REL = "review/AUDIT_REPORT.draft.md"
SIGNATURE = "signatures/bundle-attestation.sig"
HOW_SIGNED = ("The auditor makes it with `hacvsp sign bundle`; `hacvsp gate 14` verifies it "
              "against `review/REVIEWERS.json`")
TOOLING = ("OpenCode assisted with drafting and triage; the auditor reviews the findings and "
           "signs the bundle with a wallet listed in review/REVIEWERS.json")


def _read_entries(path: Path) -> tuple[list[dict] | None, str | None]:
    """A file of entries for one of the report's tables: the entries, or None when there
    is no such file. An absent file and an empty one are different facts, and the table
    says which it saw. A file that cannot be read is shown too, not hidden: the reader
    returns what is wrong with it."""
    if not path.is_file():
        return None, None
    try:
        data = json.loads(path.read_text())
    except ValueError as exc:
        return [], f"{path.name} unparseable: {exc}"
    if not isinstance(data, list):
        return [], f"{path.name} is not a JSON array"
    bad = [i for i, e in enumerate(data) if not isinstance(e, dict)]
    if bad:
        return [], f"{path.name} has non-object entry at index {bad[0]}"
    return data, None


def _field(entry: dict, *names: str):
    """The first of `names` the entry holds. An entry that leaves them all out is shown
    saying which one, `_no commit_`: never a value that reads like one. The report shows
    the governance files as they are; whether an entry is valid is each gate's question
    when it reads the file."""
    for name in names:
        if entry.get(name) not in (None, ""):
            return entry[name]
    return f"_no {names[0]}_"


def _suppressions(eng_dir: Path) -> tuple[list[str], int]:
    """(the suppressions table, how many entries it lists). governance/ is read first;
    both files present is a conflict the table names, and then nothing is counted."""
    rows = ["| Tool | Rule ID | File:Lines | Justification | Reviewer | Commit |",
            "|---|---|---|---|---|---|"]
    new_path, old_path = eng_dir / governance.SUPPRESSIONS, eng_dir / governance.LEGACY_SUPPRESSIONS
    if new_path.is_file() and old_path.is_file():
        rows.append(f"| _conflict: both {governance.SUPPRESSIONS} and {governance.LEGACY_SUPPRESSIONS} "
                    f"exist_ | | | | | |")
        return rows, 0
    entries, problem = _read_entries(new_path if new_path.is_file() else old_path)
    if problem:
        rows.append(f"| _{problem}_ | | | | | |")
    elif entries is None:
        rows.append(f"| _no suppressions file: neither {governance.SUPPRESSIONS} nor "
                    f"{governance.LEGACY_SUPPRESSIONS} is in the engagement_ | | | | | |")
    elif entries:
        for e in entries:
            commit = _field(e, "commit", "git_commit_hash")
            where = _field(e, "line_range", "function", "package")
            rows.append(f"| {_field(e, 'tool')} | {_field(e, 'finding_id')} | {_field(e, 'file')}:{where} "
                        f"| {str(_field(e, 'justification'))[:70]} | {_field(e, 'reviewer')} "
                        f"| {str(commit)[:12]} |")
    else:
        rows.append("| _none_ | | | | | |")
    return rows, len(entries or [])


def _exceptions(eng_dir: Path) -> tuple[str, int]:
    """(the exceptions table, how many entries it lists)."""
    entries, problem = _read_entries(eng_dir / governance.EXCEPTIONS)
    if problem:
        return f"_governance/EXCEPTIONS.json {problem}_", 0
    if not entries:
        legacy = eng_dir / "target" / "COVERAGE_EXCEPTIONS.md"
        return (legacy.read_text()[:2000] if legacy.exists() else "_No exceptions._"), 0
    rows = ["| Kind | Tool | Finding ID | File | Locator | Justification | Reviewer |",
            "|---|---|---|---|---|---|---|"]
    for e in entries:
        where = _field(e, "function", "line_range", "package")
        rows.append(f"| {_field(e, 'kind')} | {_field(e, 'tool')} | {_field(e, 'finding_id')} "
                    f"| {_field(e, 'file')} | {where} | {str(_field(e, 'justification'))[:70]} "
                    f"| {_field(e, 'reviewer')} |")
    return "\n".join(rows), len(entries)


def _cell(text: str) -> str:
    """A failure's text inside a table cell: one line, its pipes escaped."""
    return " ".join(str(text).split()).replace("|", "\\|")


def _triage(verdict: dict | None) -> list[str]:
    """What Stage 13's gate recorded of the agent's triage, in its own words: which
    AiWrangler gates checked it, or that it was not checked. Nothing when Stage 13 has no
    verdict, or its verdict carries none."""
    said = ((verdict or {}).get("details") or {}).get("aiwrangler_acks") if isinstance(verdict, dict) else None
    statement = said.get("statement") if isinstance(said, dict) else None
    return ["## The agent's triage", "", statement, ""] if statement else []


def render(eng_dir: Path) -> str:
    """The report's body, from its first section on: the same for the published report
    and for the draft. Every number comes from the ledger and from governance/."""
    eng_dir = Path(eng_dir)
    led = ledger.load(eng_dir)
    meta = eng_mod.load_meta(eng_dir)
    overall, reasons = ledger.rollup_with_reasons(led)
    commit = meta["target"]["commit"]
    stages = spec.stages()

    rows = []
    for s in stages:
        v = ledger.latest(led, s["order"])
        failures = "; ".join((v or {}).get("failures", []))[:160]
        rows.append(f"| {s['order']} | {s['stage']} | {s['cadence']} | "
                    f"{v['decision'] if v else 'PENDING'} | {_cell(failures)} | "
                    f"{s.get('gate', {}).get('criteria', '')} |")

    latest = ledger.latest_map(led)
    counted = [v.get("decision") for v in latest.values()]
    pr_note = f" ({reasons['pr_commit_tier']})" if "pr_commit_tier" in reasons else ""
    rel_note = f" ({reasons['release_gate_tier']})" if "release_gate_tier" in reasons else ""
    reviewer = meta.get("reviewer") or {}
    suppressions, n_suppressions = _suppressions(eng_dir)
    exceptions, n_exceptions = _exceptions(eng_dir)

    deploys = (meta.get("deployment") or {}).get("addresses") or {}
    if deploys:
        deployment = []
        for addr, info in deploys.items():
            if isinstance(info, dict):
                deployment.append(f"- `{addr}` -> `{info.get('name', '?')}` on `{info.get('chain', '?')}` "
                                  f"(bytecode match: `{info.get('bytecode_match', 'pending')}`)")
            else:
                deployment.append(f"- `{addr}` -> `{info}`")
    else:
        deployment = ["_No on-chain deployment recorded. This audit examines the "
                      "source code at the commit above; deployed bytecode matching "
                      "is pending deployment._"]

    return "\n".join([
        "## Executive Summary & Target Commit",
        "",
        f"- Engagement: `{meta.get('name')}`",
        f"- Target: `{meta['target']['repo']}` @ `{commit}`",
        f"- Canonical source: `{meta.get('canonical_source', meta['target']['repo'])}`",
        f"- Overall: PR tier **{overall['pr_commit_tier']}**{pr_note}, "
        f"Release tier **{overall['release_gate_tier']}**{rel_note}",
        f"- Auditor: **{reviewer.get('name', 'the auditor')}**",
        f"- Review type: {reviewer.get('type', 'self-review')}",
        f"- Tooling and assistance: {reviewer.get('ai_assistance', TOOLING)}",
        f"- Signature: `{SIGNATURE}`. {HOW_SIGNED}.",
        "",
        "### Audit Summary Counts",
        "",
        "| Metric | Count |",
        "|---|---|",
        f"| Stages GO | {counted.count('GO')} |",
        f"| Stages NO_GO | {counted.count('NO_GO')} |",
        f"| Stages DRY_RUN | {counted.count('DRY_RUN')} |",
        f"| Stages PENDING | {len(stages) - len(latest)} |",
        f"| Governance suppressions | {n_suppressions} |",
        f"| Governance exceptions | {n_exceptions} |",
        "",
        "## Verification Methodology & Stage-by-Stage Results",
        "",
        "| # | Stage | Cadence | Verdict | Failures | Gate criteria (SPEC) |",
        "|---|---|---|---|---|---|",
        *rows,
        "",
        *_triage(ledger.latest(led, 13)),
        "## Active Suppressions & Exceptions Inventory",
        "",
        *suppressions,
        "",
        "## Coverage Exceptions Audit",
        "",
        exceptions,
        "",
        "## On-Chain Deployment & Bytecode Verification Mapping",
        "",
        *deployment,
        "",
    ])


def _headline(eng_dir: Path) -> tuple[str, str, str]:
    """(the report's file name, the pipeline's line with its version and the commit)."""
    meta = eng_mod.load_meta(eng_dir)
    version = meta.get("spec_version", spec.load_spec()["version"])
    commit = meta["target"]["commit"]
    name = spec.stage_by_order(14)["requirements"]["report"]["file"]
    return name, version, commit


def final(eng_dir: Path) -> str:
    """The published report. Its one line under the title names the pipeline, the commit
    and the signature: where it is and what verifies it. It states no status: the file is
    written before the signature exists."""
    eng_dir = Path(eng_dir)
    name, version, commit = _headline(eng_dir)
    return "\n".join([
        f"# {name}",
        "",
        f"_kodr.pro smart contract audit pipeline ({version}) | commit `{commit}` "
        f"| signature: `{SIGNATURE}`, verified by `hacvsp gate 14` against `review/REVIEWERS.json`_",
        "",
        render(eng_dir),
    ])


def draft(eng_dir: Path) -> str:
    """The draft `hacvsp report` writes: the published report's body under a title that
    says it is an unsigned draft."""
    eng_dir = Path(eng_dir)
    name, version, commit = _headline(eng_dir)
    return "\n".join([
        f"# {name} (UNSIGNED DRAFT | commit `{commit}`)",
        "",
        f"_kodr.pro smart contract audit pipeline ({version}) | commit `{commit}` "
        "| UNSIGNED DRAFT, rendered by `hacvsp report` from the ledger. Stage 14 assembles "
        "the report and the auditor signs the bundle._",
        "",
        render(eng_dir),
    ])


def render_draft(eng_dir: Path) -> Path:
    """`hacvsp report`: the draft, written where the engagement keeps it."""
    out = Path(eng_dir) / DRAFT_REL
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(draft(eng_dir))
    return out


def bundle_status(eng_dir: Path) -> list[str]:
    """What the ledger records of the bundle's signature: Stage 14's latest verdict. A
    verdict is of the run it names, and the bundle may have changed since, so the second
    line says how to judge the bundle as it stands."""
    eng_dir = Path(eng_dir)
    verdict = ledger.latest(ledger.load(eng_dir), 14)
    if verdict is None:
        said = "no Stage 14 verdict in the ledger: the bundle has not been assembled and judged"
    elif verdict.get("decision") == "GO":
        said = (f"Stage 14's latest verdict is GO (run {verdict.get('run_id')}, {verdict.get('timestamp')}): "
                "the gate verified the bundle's signature in that run")
    else:
        said = (f"Stage 14's latest verdict is {verdict.get('decision')} (run {verdict.get('run_id')}, "
                f"{verdict.get('timestamp')}): the bundle's signature is not verified")
    return [f"bundle: {said}.",
            f"to judge the bundle as it stands now: hacvsp gate 14 --engagement {eng_dir.name}"]
