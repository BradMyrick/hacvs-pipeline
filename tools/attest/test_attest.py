import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import attest  # noqa: E402
from hacvsp import signing  # noqa: E402
from hacvsp.ui import drafts  # noqa: E402


def make_engagement(td: Path) -> Path:
    eng = td / "engagements" / "demo"
    (eng / "artifacts").mkdir(parents=True)
    (eng / "governance").mkdir()
    (eng / "signatures").mkdir()
    (eng / "target").mkdir()
    meta = {
        "name": "demo",
        "target": {"repo": "https://example.invalid/repo", "commit": "a" * 40},
        "spec_version": "v0.2.0",
        "applicability": {},
    }
    (eng / "engagement.json").write_text(json.dumps(meta))
    (eng / "GATE_LEDGER.json").write_text(json.dumps(
        {"overall": {"pr_commit_tier": "GO", "release_gate_tier": "GO"}, "verdicts": []}))
    _, _, required = signing.stage14_spec()
    report_file, _, _ = signing.stage14_spec()
    for rel in required:
        if rel in (report_file, signing.PROVENANCE):
            continue
        p = eng / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{}")
    return eng


class TestAttest(unittest.TestCase):
    def test_assemble_header_commit_and_unsigned_banner(self):
        with tempfile.TemporaryDirectory() as td:
            eng = make_engagement(Path(td))
            self.assertEqual(attest.assemble(eng), 0)
            report_file, _, _ = signing.stage14_spec()
            report = (eng / report_file).read_text()
            self.assertIn("a" * 40, report.splitlines()[2])
            # The published report states no status of its own: it is written before the
            # signature exists. Until 2026-12-18 it said UNSIGNED for ever, signed or not.
            # It names where its signature is and what verifies it.
            self.assertNotIn("UNSIGNED", report)
            self.assertNotIn("SIGNED (", report)
            self.assertIn("signature: `signatures/bundle-attestation.sig`, verified by `hacvsp gate 14` "
                          "against `review/REVIEWERS.json`", report.splitlines()[2])
            header = report.split("## Verification Methodology", 1)[0]
            self.assertIn("Auditor: **the auditor**", header)
            self.assertIn("kodr.pro smart contract audit pipeline", header)
            for forbidden in ("PausedSet", "zero-treasury", "12 mutant-kill", "uninitialized-local x3"):
                self.assertNotIn(forbidden, report)
            manifest = json.loads((eng / "artifacts" / "bundle-manifest.json").read_text())
            self.assertIn("bundle_digest", manifest)
            self.assertEqual(manifest["missing"], [])
            prov = (eng / "artifacts" / "provenance.intoto.jsonl").read_text().strip()
            self.assertIn("in-toto.io/Statement", prov)
            self.assertEqual(len(prov.splitlines()), 1)
            # The statement's subject is the report it is about, and its source is the
            # pinned commit. Until 2026-12-18 the subject was a hash of the engagement's
            # name and the commit, which named no file.
            statement = json.loads(prov)
            report_bytes = (eng / report_file).read_bytes()
            self.assertEqual(statement["subject"],
                             [{"name": "demo", "digest": {"sha256": hashlib.sha256(report_bytes).hexdigest()}}])
            predicate = statement["predicate"]
            self.assertEqual(predicate["materials"],
                             [{"uri": "https://example.invalid/repo", "digest": {"sha1": "a" * 40}}])
            self.assertEqual(predicate["invocation"]["parameters"], {"commit": "a" * 40, "engagement": "demo"})
            self.assertNotIn("buildInvocationId", predicate["metadata"])  # not launched by hacvsp stage

    def test_the_statement_follows_the_format_it_names_and_lists_the_stage_runs(self):
        """SLSA provenance v0.2 (https://slsa.dev/spec/v0.2/provenance) has these fields
        and no others. The report was built from the ledger's latest verdicts for stages
        1 to 13; the verdict on Stage 14, the report's own stage, is left out."""
        with tempfile.TemporaryDirectory() as td:
            eng = make_engagement(Path(td))
            led = json.loads((eng / "GATE_LEDGER.json").read_text())
            led["verdicts"] = [
                {"stage": 3, "decision": "GO", "run_id": "r3", "commit": "a" * 40},
                {"stage": 9, "decision": "NO_GO", "run_id": "r9-first", "commit": "a" * 40},
                {"stage": 9, "decision": "GO", "run_id": "r9", "commit": "a" * 40},  # supersedes r9-first
                {"stage": 14, "decision": "NO_GO", "run_id": "r14", "commit": "a" * 40},
            ]
            (eng / "GATE_LEDGER.json").write_text(json.dumps(led))
            with mock.patch.dict(os.environ, {"HACVSP_RUN_ID": "20261218T000000Z-s14-abcdef"}):
                self.assertEqual(attest.assemble(eng), 0)
                self.assertEqual(attest.assemble(eng), 0)  # a second assembly appends; nothing is rewritten
            lines = (eng / signing.PROVENANCE).read_text().splitlines()
            self.assertEqual(len(lines), 2)
            statement = json.loads(lines[-1])
            self.assertEqual(statement["_type"], "https://in-toto.io/Statement/v0.1")
            self.assertEqual(statement["predicateType"], "https://slsa.dev/provenance/v0.2")
            self.assertEqual(sorted(statement), ["_type", "predicate", "predicateType", "subject"])
            predicate = statement["predicate"]
            self.assertEqual(sorted(predicate), ["buildConfig", "buildType", "builder", "invocation",
                                                 "materials", "metadata"])
            self.assertEqual(predicate["builder"], {"id": "https://kodr.pro/hacvsp@v0.2.0"})
            self.assertEqual(predicate["buildType"], "https://kodr.pro/hacvsp/build-types/audit-report")
            self.assertEqual(sorted(predicate["invocation"]), ["configSource", "parameters"])
            self.assertEqual(sorted(predicate["invocation"]["configSource"]), ["entryPoint", "uri"])
            self.assertEqual(sorted(predicate["materials"][0]), ["digest", "uri"])
            metadata = predicate["metadata"]
            self.assertEqual(sorted(metadata), ["buildFinishedOn", "buildInvocationId", "buildStartedOn",
                                                "completeness", "reproducible"])
            self.assertEqual(metadata["buildInvocationId"], "20261218T000000Z-s14-abcdef")
            self.assertEqual(metadata["completeness"], {"parameters": False, "environment": False, "materials": False})
            self.assertIs(metadata["reproducible"], False)
            self.assertLessEqual(metadata["buildStartedOn"], metadata["buildFinishedOn"])
            self.assertEqual(predicate["buildConfig"]["stages"], [
                {"stage": 3, "run_id": "r3", "decision": "GO", "commit": "a" * 40},
                {"stage": 9, "run_id": "r9", "decision": "GO", "commit": "a" * 40}])

    def test_no_client_specific_strings_in_drafts(self):
        draft_src = (ROOT / "lib" / "hacvsp" / "ui" / "drafts.py").read_text()
        for forbidden in ("Escrow exact accounting", "executeJob", "test_Kill237", "F-1 defense",
                          "terms-extend-only", "17 tests"):
            self.assertNotIn(forbidden, draft_src)
        self.assertIn("I reviewed the threat model", draft_src)
        self.assertIn("THREAT_MODEL.md", drafts.DRAFTS)

    def test_dual_suppression_sources_reported_as_conflict_in_report(self):
        with tempfile.TemporaryDirectory() as td:
            eng = make_engagement(Path(td))
            from hacvsp import governance
            (eng / governance.SUPPRESSIONS).write_text("[]")
            (eng / governance.LEGACY_SUPPRESSIONS).write_text("[]")
            self.assertEqual(attest.assemble(eng), 0)
            report_file, _, _ = signing.stage14_spec()
            self.assertIn("conflict:", (eng / report_file).read_text())


if __name__ == "__main__":
    unittest.main()
