#!/usr/bin/env python3
"""HACVSP Attestation Engine: assemble, hash, and verify the evidence bundle.

Subcommands:
  assemble --engagement DIR   render report + bundle-manifest.json + provenance.intoto.jsonl
  verify   --engagement DIR   recompute digests and check signatures/bundle-attestation.sig
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


def _load_json_list(path: Path) -> tuple[list[dict], str | None]:
    if not path.is_file():
        return [], None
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


def assemble(eng: Path) -> int:
    from hacvsp import governance, ledger as L, signing, spec as S  # noqa: E402

    led = L.load(eng)
    overall, reasons = L.rollup_with_reasons(led)
    meta = json.loads((eng / "engagement.json").read_text())
    commit = meta["target"]["commit"]
    report_file, _, required_files = signing.stage14_spec()

    # ---- stage-by-stage table
    rows = []
    for s in S.stages():
        v = L.latest(led, s["order"])
        rows.append(
            f"| {s['order']} | {s['stage']} | {s['cadence']} | "
            f"{v['decision'] if v else 'PENDING'} | {s.get('gate', {}).get('criteria', '')} |"
        )

    # ---- suppressions inventory (governance/ first; both present is an explicit conflict)
    supp_rows = ["| Tool | Rule ID | File:Lines | Justification | Reviewer | Commit |",
                 "|---|---|---|---|---|---|"]
    new_supp = eng / governance.SUPPRESSIONS
    old_supp = eng / governance.LEGACY_SUPPRESSIONS
    if new_supp.is_file() and old_supp.is_file():
        supps, supp_err = [], f"conflict: both {governance.SUPPRESSIONS} and {governance.LEGACY_SUPPRESSIONS} exist"
    else:
        supp_path = new_supp if new_supp.is_file() else old_supp
        supps, supp_err = _load_json_list(supp_path)
    if supp_err:
        supp_rows.append(f"| _{supp_err}_ | | | | | |")
    elif supps:
        for e in supps:
            csha = e.get("commit") or e.get("git_commit_hash") or "?"
            loc = e.get("line_range") or e.get("function") or e.get("package") or "?"
            supp_rows.append(
                f"| {e.get('tool', '?')} | {e.get('finding_id', '?')} "
                f"| {e.get('file', '?')}:{loc} "
                f"| {str(e.get('justification', '?'))[:70]} "
                f"| {e.get('reviewer', '?')} | {str(csha)[:12]} |"
            )
    else:
        supp_rows.append("| _none_ | | | | | |")

    # ---- coverage and other exceptions inventory
    exc_path = eng / governance.EXCEPTIONS
    excs, exc_err = _load_json_list(exc_path)
    if exc_err:
        cov_text = f"_governance/EXCEPTIONS.json {exc_err}_"
    elif excs:
        exc_lines = ["| Kind | Tool | Finding ID | File | Locator | Justification | Reviewer |",
                     "|---|---|---|---|---|---|---|"]
        for e in excs:
            loc = e.get("function") or e.get("line_range") or e.get("package") or "-"
            exc_lines.append(
                f"| {e.get('kind', '?')} | {e.get('tool', '?')} | {e.get('finding_id', '?')} "
                f"| {e.get('file', '?')} | {loc} "
                f"| {str(e.get('justification', '?'))[:70]} | {e.get('reviewer', '?')} |"
            )
        cov_text = "\n".join(exc_lines)
    else:
        cov_exc = eng / "target" / "COVERAGE_EXCEPTIONS.md"
        cov_text = cov_exc.read_text()[:2000] if cov_exc.exists() else "_No exceptions._"

    # ---- summary counts from ledger and governance (never hard-coded)
    latest_verdicts = L.latest_map(led)
    go_count = sum(1 for v in latest_verdicts.values() if v.get("decision") == "GO")
    nogo_count = sum(1 for v in latest_verdicts.values() if v.get("decision") == "NO_GO")
    dry_count = sum(1 for v in latest_verdicts.values() if v.get("decision") == "DRY_RUN")
    pending_count = len(S.stages()) - len(latest_verdicts)

    deploys = meta.get("deployment", {}).get("addresses", {})
    if deploys:
        dep_lines = []
        for addr, info in deploys.items():
            if isinstance(info, dict):
                dep_lines.append(
                    f"- `{addr}` -> `{info.get('name', '?')}` on `{info.get('chain', '?')}` "
                    f"(bytecode match: `{info.get('bytecode_match', 'pending')}`)")
            else:
                dep_lines.append(f"- `{addr}` -> `{info}`")
    else:
        dep_lines = ["_No on-chain deployment recorded. This audit examines the "
                     "source code at the commit above; deployed bytecode matching "
                     "is pending deployment._"]

    reviewer = meta.get("reviewer", {})
    rev_name = reviewer.get("name", "the auditor")
    rev_type = reviewer.get("type", "self-review")
    rev_ai = reviewer.get("ai_assistance",
                          "OpenCode assisted with drafting and triage; the auditor reviewed "
                          "findings and signed with a wallet in review/REVIEWERS.json")

    signed_bundle = (eng / "signatures" / "bundle-attestation.sig").is_file() \
        and (eng / "signatures" / "bundle-attestation.eip712.json").is_file()
    sig_status = ("SIGNED (wallet attestation present in signatures/bundle-attestation.*)"
                  if signed_bundle else "UNSIGNED (draft; run `hacvsp sign bundle` to sign)")

    pr_note = f" ({reasons['pr_commit_tier']})" if "pr_commit_tier" in reasons else ""
    rel_note = f" ({reasons['release_gate_tier']})" if "release_gate_tier" in reasons else ""

    report_body = "\n".join([
        f"# {report_file}",
        "",
        f"_kodr.pro smart contract audit pipeline ({meta.get('spec_version', S.load_spec()['version'])}) "
        f"| commit `{commit}` | {sig_status}_",
        "",
        "## Executive Summary & Target Commit",
        "",
        f"- Engagement: `{meta.get('name')}`",
        f"- Target: `{meta['target']['repo']}` @ `{commit}`",
        f"- Canonical source: `{meta.get('canonical_source', meta['target']['repo'])}`",
        f"- Overall: PR tier **{overall['pr_commit_tier']}**{pr_note}, "
        f"Release tier **{overall['release_gate_tier']}**{rel_note}",
        f"- Auditor: **{rev_name}**",
        f"- Review type: {rev_type}",
        f"- Tooling and assistance: {rev_ai}",
        f"- Attestation status: {sig_status}",
        "",
        "### Audit Summary Counts",
        "",
        "| Metric | Count |",
        "|---|---|",
        f"| Stages GO | {go_count} |",
        f"| Stages NO_GO | {nogo_count} |",
        f"| Stages DRY_RUN | {dry_count} |",
        f"| Stages PENDING | {pending_count} |",
        f"| Governance suppressions | {len(supps)} |",
        f"| Governance exceptions | {len(excs)} |",
        "",
        "## Verification Methodology & Stage-by-Stage Results",
        "",
        "| # | Stage | Cadence | Verdict | Gate criteria (SPEC) |",
        "|---|---|---|---|---|",
        *rows,
        "",
        "## Active Suppressions & Exceptions Inventory",
        "",
        *supp_rows,
        "",
        "## Coverage Exceptions Audit",
        "",
        cov_text,
        "",
        "## On-Chain Deployment & Bytecode Verification Mapping",
        "",
        *dep_lines,
        "",
    ]) + "\n"
    (eng / report_file).write_text(report_body)

    # ---- Provenance of the report: an in-toto statement whose subject is the report
    # just written, built by this pipeline from the source at the pinned commit. Until
    # 2026-12-18 the subject was a hash of the engagement's name and the commit, which
    # named no artifact.
    gha = Path("/github/workspace").exists()
    prov_digest = hashlib.sha256(report_body.encode()).hexdigest()
    prov = {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{"name": meta.get("name"), "digest": {"sha256": prov_digest}}],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": {
            "builder": {"id": f"https://kodr.pro/hacvsp@{meta.get('spec_version', S.load_spec()['version'])}"},
            "buildType": "hacvsp-release-gate",
            "source": meta["target"]["repo"],
            "parameters": {"commit": commit, "ci_github_attestation": gha},
        },
    }
    (eng / "artifacts").mkdir(parents=True, exist_ok=True)
    with open(eng / "artifacts" / "provenance.intoto.jsonl", "a") as f:
        f.write(json.dumps(prov) + "\n")

    # ---- bundle manifest (all required SPEC bundle files except the signature itself)
    files = {}
    for rel in required_files:
        p = eng / rel
        files[rel] = sha256_file(p) if p.is_file() else None
    bundle_digest = hashlib.sha256(
        json.dumps(files, sort_keys=True).encode()
    ).hexdigest()
    manifest = {
        "engagement": meta.get("name"),
        "target_commit": commit,
        "spec_version": meta.get("spec_version", S.load_spec()["version"]),
        "files": files,
        "bundle_digest": bundle_digest,
        "missing": [k for k, v in files.items() if v is None],
    }
    (eng / "artifacts" / "bundle-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n")

    print(f"[attest] {report_file} rendered; bundle_digest={bundle_digest[:16]}... "
          f"missing={manifest['missing'] or 'none'}")
    return 0


def verify(eng: Path) -> int:
    manifest_path = eng / "artifacts" / "bundle-manifest.json"
    if not manifest_path.exists():
        print("[attest] bundle-manifest.json missing", file=sys.stderr)
        return 1
    manifest = json.loads(manifest_path.read_text())
    mismatches = []
    for rel, want in manifest["files"].items():
        if want is None:
            mismatches.append(f"{rel}: was missing at assembly")
            continue
        p = eng / rel
        got = sha256_file(p) if p.exists() else None
        if got != want:
            mismatches.append(f"{rel}: digest drift {got} != {want}")
    sig_file = eng / "signatures" / "bundle-attestation.sig"
    if not sig_file.exists():
        mismatches.append("signatures/bundle-attestation.sig missing")
    print(json.dumps({"ok": not mismatches, "mismatches": mismatches}, indent=2))
    return 0 if not mismatches else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("assemble", "verify"):
        s = sub.add_parser(name)
        s.add_argument("--engagement", type=Path, required=True)
    args = ap.parse_args(argv)
    eng = args.engagement.resolve()
    return assemble(eng) if args.cmd == "assemble" else verify(eng)


if __name__ == "__main__":
    sys.exit(main())
