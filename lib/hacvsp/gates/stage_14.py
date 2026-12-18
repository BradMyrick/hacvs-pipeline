"""Stage 14 gate: evidence bundle integrity, report checks, provenance, and wallet attestation.

Reads SPEC.json stage 14 requirements for the report filename, mandatory section
headings, and published bundle file list. Recomputes the SHA-256 of every file in
artifacts/bundle-manifest.json from disk and recomputes bundle_digest. Checks that
the report names the pinned commit and every mandatory section. Holds the provenance
statement in artifacts/provenance.intoto.jsonl to the report (its subject is the
report as it stands), to the engagement (its source is the pinned commit of that
repository) and to the ledger (the stage runs it lists are the ledger's latest
verdicts for stages 1 to 13), and verifies HacvspBundleAttestation through cast 1.9.0
against review/REVIEWERS.json. Every check is recorded when it passes as well as when
it fails: a GO says what it checked.
"""
from __future__ import annotations

import hashlib
import re

from .. import engagement as eng_mod
from .. import evidence as ev
from .. import ledger
from .. import sig
from .. import signing
from ..gatecore import Collector


def _missing_sections(text: str, required: list[str]) -> list[str]:
    return [
        heading for heading in required
        if not re.search(rf"^#+\s+.*{re.escape(heading)}", text, re.IGNORECASE | re.MULTILINE)
    ]


def _as_the_ledger_holds(bound: tuple[int, dict], led: dict) -> tuple[bool, str]:
    """() for the collector: the bound statement's listed stage runs are the ledger's."""
    line, stmt = bound
    problems = signing.ledger_problems(stmt, led)
    if not problems:
        return True, ""
    return False, (f"{signing.PROVENANCE} line {line}: the report was assembled from other stage "
                   f"runs than the ledger holds: {'; '.join(problems[:4])}. Run Stage 14 again "
                   "to assemble it from the ledger as it stands")


def evaluate(c: Collector, run: ev.Run) -> None:
    loaded = c.parse("bundle.spec", signing.stage14_spec)
    if loaded is None:
        return
    c.add("bundle.spec", True)
    report_file, mandatory_sections, _ = loaded

    commit = (run.meta.get("target") or {}).get("commit")
    if not sig.COMMIT.match(str(commit or "")):
        c.add("bundle.commit", False, f"run carries invalid commit {commit!r}")
        return

    report_text = c.eng_text(report_file)
    if report_text is not None:
        c.add("report.commit", commit in report_text,
              f"{report_file} does not contain the pinned commit {commit}")
        missing = _missing_sections(report_text, mandatory_sections)
        c.add("report.sections", not missing,
              f"{report_file} is missing required section heading(s): {', '.join(missing)}")

    prov_text = c.eng_text(signing.PROVENANCE)
    if prov_text is not None:
        report = c.eng_path(report_file)
        bound: list[tuple[int, dict]] = []

        def binds() -> bool:
            meta = eng_mod.load_meta(run.eng)
            target = meta.get("target") if isinstance(meta.get("target"), dict) else {}
            name, repo = meta.get("name"), target.get("repo")
            if not (isinstance(name, str) and name.strip() and isinstance(repo, str) and repo.strip()):
                raise ev.EvidenceError("engagement.json names no engagement or no repository, so "
                                       "the provenance statement can be bound to neither")
            bound.append(signing.bound_statement(
                prov_text, report_file=report_file, name=name, repo=repo, commit=commit,
                report_digest=hashlib.sha256(report.read_bytes()).hexdigest() if report.is_file() else None))
            return True

        # The statement binds the report to the engagement; then the ledger judges
        # whether the report is still what the engagement's stage runs say.
        if c.check("bundle.provenance", binds):
            c.check("report.ledger", lambda: _as_the_ledger_holds(bound[0], ledger.load(run.eng)))

    toolchain = run.meta.get("toolchain")
    if not isinstance(toolchain, dict):
        c.add("bundle.toolchain", False, "run metadata carries no toolchain object")
        return
    c.add("bundle.toolchain", True)

    verified = c.parse(
        "bundle.manifest",
        lambda: signing.verify_bundle_manifest(
            run.eng, commit, expected_spec_version=toolchain.get("spec_version")),
    )
    if verified is None:
        return
    c.add("bundle.manifest", True)
    bundle_digest, manifest = verified
    c.note("bundle_digest", manifest["bundle_digest"])
    c.note("bundle_files", sorted(manifest["files"]))

    meta = eng_mod.load_meta(run.eng)
    name, repo = meta.get("name"), (meta.get("target") or {}).get("repo")
    if not isinstance(name, str) or not name.strip() or not isinstance(repo, str) or not repo.strip():
        c.add("bundle.engagement", False, "engagement.json names no engagement or no repository")
        return
    c.add("bundle.engagement", True)

    fields = {
        "engagement": name,
        "repo": repo,
        "commit": sig.commit32(commit),
        "bundleDigest": bundle_digest,
        "toolchain": sig.digest(sig.canonical(toolchain)),
        "specVersion": manifest["spec_version"],
    }
    sig.signed(c, run, sig.STEMS[sig.BUNDLE], sig.BUNDLE, fields, role=sig.ROLE)
