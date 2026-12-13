"""Stage 14 gate: evidence bundle integrity, report checks, provenance, and wallet attestation.

Reads SPEC.json stage 14 requirements for the report filename, mandatory section
headings, and published bundle file list. Recomputes the SHA-256 of every file in
artifacts/bundle-manifest.json from disk and recomputes bundle_digest. Checks that
the report names the pinned commit and every mandatory section, checks
artifacts/provenance.intoto.jsonl for an in-toto statement at the pinned commit,
and verifies HacsvpBundleAttestation through cast 1.9.0 against review/REVIEWERS.json.
"""
from __future__ import annotations

import json
import re

from .. import engagement as eng_mod
from .. import evidence as ev
from .. import sig
from .. import signing
from ..gatecore import Collector


def _missing_sections(text: str, required: list[str]) -> list[str]:
    return [
        heading for heading in required
        if not re.search(rf"^#+\s+.*{re.escape(heading)}", text, re.IGNORECASE | re.MULTILINE)
    ]


def _check_provenance(text: str, commit: str) -> None:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise ev.EvidenceError(f"{signing.PROVENANCE} has no provenance statement")
    matched = False
    for idx, line in enumerate(lines, start=1):
        try:
            obj = json.loads(line)
        except ValueError as exc:
            raise ev.EvidenceError(f"{signing.PROVENANCE} line {idx} is not JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ev.EvidenceError(f"{signing.PROVENANCE} line {idx} is not a JSON object")
        stmt_type = obj.get("_type")
        pred = obj.get("predicate")
        params = pred.get("parameters") if isinstance(pred, dict) else None
        if (isinstance(stmt_type, str) and stmt_type.startswith("https://in-toto.io/Statement")
                and isinstance(params, dict) and params.get("commit") == commit):
            matched = True
    if not matched:
        raise ev.EvidenceError(
            f"{signing.PROVENANCE} contains no in-toto Statement for commit {commit}")


def evaluate(c: Collector, run: ev.Run) -> None:
    loaded = c.parse("bundle.spec", signing.stage14_spec)
    if loaded is None:
        return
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
        c.check("bundle.provenance", lambda: (_check_provenance(prov_text, commit) or True))

    toolchain = run.meta.get("toolchain")
    if not isinstance(toolchain, dict):
        c.add("bundle.toolchain", False, "run metadata carries no toolchain object")
        return

    verified = c.parse(
        "bundle.manifest",
        lambda: signing.verify_bundle_manifest(
            run.eng, commit, expected_spec_version=toolchain.get("spec_version")),
    )
    if verified is None:
        return
    bundle_digest, manifest = verified
    c.note("bundle_digest", manifest["bundle_digest"])
    c.note("bundle_files", sorted(manifest["files"]))

    meta = eng_mod.load_meta(run.eng)
    name, repo = meta.get("name"), (meta.get("target") or {}).get("repo")
    if not isinstance(name, str) or not name.strip() or not isinstance(repo, str) or not repo.strip():
        c.add("bundle.engagement", False, "engagement.json names no engagement or no repository")
        return

    fields = {
        "engagement": name,
        "repo": repo,
        "commit": sig.commit32(commit),
        "bundleDigest": bundle_digest,
        "toolchain": sig.digest(sig.canonical(toolchain)),
        "specVersion": manifest["spec_version"],
    }
    sig.signed(c, run, sig.STEMS[sig.BUNDLE], sig.BUNDLE, fields, role=sig.ROLE)
