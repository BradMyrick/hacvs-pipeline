import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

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
    def test_assemble_and_verify_header_commit_and_unsigned_banner(self):
        with tempfile.TemporaryDirectory() as td:
            eng = make_engagement(Path(td))
            self.assertEqual(attest.assemble(eng), 0)
            report_file, _, _ = signing.stage14_spec()
            report = (eng / report_file).read_text()
            self.assertIn("a" * 40, report.splitlines()[2])
            self.assertIn("UNSIGNED", report)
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
            # The statement's subject is the report it is about. Until 2026-12-18 it was a
            # hash of the engagement's name and the commit, which named no artifact.
            statement = json.loads(prov.splitlines()[-1])
            report = (eng / report_file).read_text()
            self.assertEqual(statement["subject"],
                             [{"name": "demo", "digest": {"sha256": hashlib.sha256(report.encode()).hexdigest()}}])
            self.assertEqual(statement["predicate"]["parameters"]["commit"], "a" * 40)
            self.assertEqual(attest.verify(eng), 1)  # signature absent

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
