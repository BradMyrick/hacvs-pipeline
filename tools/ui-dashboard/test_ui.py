import hashlib
import json
import pathlib
import sys
import tempfile
import unittest
import threading
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))

import hacvsp.insights as insights          # noqa: E402
import hacvsp.spec as spec                  # noqa: E402
from hacvsp.ui import actions               # noqa: E402


def make_engagement(root: pathlib.Path, slug="t-eng"):
    edir = root / "engagements" / slug
    (edir / "artifacts").mkdir(parents=True)
    (edir / "review").mkdir(parents=True)
    (edir / "target").mkdir(parents=True)
    (edir / "engagement.json").write_text(json.dumps(
        {"name": slug, "target": {"repo": "x", "commit": "a" * 40, "subdir": None}}))
    def verdict(stage, files, details=None):
        """One sealed run of `files` and its verdict, as the CLI records them."""
        run_id = f"20261218T000000Z-s{stage:02d}-abcdef"
        run = edir / "artifacts" / "runs" / run_id
        (run / "artifacts").mkdir(parents=True, exist_ok=True)
        sealed = {}
        for rel, content in files.items():
            data = json.dumps(content).encode()
            (run / rel).write_bytes(data)
            sealed[rel] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
        (run / "RUN.json").write_text(json.dumps({"stage": stage, "status": "completed", "artifacts": sealed}))
        verdicts.append({"stage": stage, "decision": "NO_GO", "run_id": run_id, "details": details or {},
                         "commit": "a" * 40})

    verdicts = [{"stage": 1, "decision": "GO"}]
    verdict(3, {"static-analysis-summary.json": {
        "unsuppressed_findings": [
            {"engine": "slither", "check": "reentrancy-no-eth", "severity": "medium",
             "file": "src/V.sol", "lines": "10-20", "description": "x"}],
        "suppressed_findings": [], "suppression_canonical_digests": ["deadbeef" * 8]}})
    verdict(9, {"mutation-report.json": {"survivors": [
        {"id": "5", "op": "X", "file": "src/V.sol", "loc": "1:1", "from": "a", "to": "b"}]}})
    (edir / "GATE_LEDGER.json").write_text(json.dumps(
        {"overall": {"pr_commit_tier": "GO", "release_gate_tier": "NO_GO"}, "verdicts": verdicts}))
    return edir


class TestInsights(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.edir = make_engagement(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_findings_includes_untriaged(self):
        items = insights.findings_data("t-eng", self.root)
        ids = [i["id"] for i in items]
        self.assertIn("slither:reentrancy-no-eth:src/V.sol:10-20", ids)
        self.assertIn("mutant:5", ids)

    def test_findings_excludes_survivors_an_exception_names(self):
        """Since 2026-12-18 triage is an entry in governance/EXCEPTIONS.json, as Stage 9's
        gate reads it; the target's triage document is no longer what the gate reads."""
        (self.edir / "governance").mkdir(exist_ok=True)
        (self.edir / "governance" / "EXCEPTIONS.json").write_text(json.dumps([
            {"tool": "forge-mutate", "finding_id": "5", "file": "src/V.sol", "kind": "mutation",
             "function": "f", "commit": "a" * 40, "justification": "equivalent", "reviewer": "anvil0"}]))
        items = insights.findings_data("t-eng", self.root)
        self.assertFalse(any(i["id"] == "mutant:5" for i in items))

    def test_pending_unratified_digests(self):
        p = insights.pending_data("t-eng", self.root)
        self.assertEqual(p["unratified_suppression_digests"], ["deadbeefdead"])
        (self.edir / "review" / "MANUAL_REVIEW_SIGNOFF.md").write_text(
            "ratified deadbeefdead ok")
        p = insights.pending_data("t-eng", self.root)
        self.assertEqual(p["unratified_suppression_digests"], [])


class TestActions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.edir = make_engagement(self.root)
        self._patch(spec, "REPO_ROOT", self.root)

    def _patch(self, mod, name, value):
        old = getattr(mod, name)
        setattr(mod, name, value)
        self.addCleanup(setattr, mod, name, old)

    def tearDown(self):
        self.tmp.cleanup()

    def test_add_suppression_writes_to_governance_without_touching_target(self):
        entry = actions.add_suppression(
            "t-eng",
            {"tool": "slither", "finding_id": "reentrancy-no-eth",
             "file": "src/V.sol", "line_range": "10-20"},
            "test justification", "tester")
        self.assertEqual(entry["commit"], "a" * 40)
        self.assertNotIn("reviewer_signature", entry)
        entries = json.loads((self.edir / "governance" / "suppressions.json").read_text())
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["finding_id"], "reentrancy-no-eth")
        from hacvsp import governance
        self.assertFalse((self.edir / governance.LEGACY_SUPPRESSIONS).exists())
        self.assertTrue((self.edir / "activity.log").exists())

    def test_save_review_doc_warns_missing_sections(self):
        missing = actions.save_review_doc(
            "t-eng", "THREAT_MODEL.md", "# Threat Model\n\nno sections")
        self.assertTrue(any("Actor Matrix" in m for m in missing))
        missing2 = actions.save_review_doc(
            "t-eng", "THREAT_MODEL.md",
            "# TM\n## Actor Matrix\n## Trust Boundaries\n## Economic Vectors\n## MEV Exposure\n")
        self.assertEqual(missing2, [])

    def test_dashboard_ssh_signoff_is_retired(self):
        for fn in (actions.do_signoff, actions.do_signoff_ui):
            with self.assertRaisesRegex(RuntimeError, "hacvsp sign signoff"):
                fn("t-eng", "tester")


class TestServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        make_engagement(self.root)
        import hacvsp.spec as spec_mod
        self._old = spec_mod.REPO_ROOT
        spec_mod.REPO_ROOT = self.root
        from hacvsp.ui.server import UiHandler
        from http.server import ThreadingHTTPServer
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), UiHandler)
        self.port = self.httpd.server_address[1]
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        import hacvsp.spec as spec_mod
        spec_mod.REPO_ROOT = self._old
        self.httpd.shutdown()
        self.tmp.cleanup()

    def _get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
            return r.status, r.read().decode()

    def test_fleet_200(self):
        code, body = self._get("/")
        self.assertEqual(code, 200)
        self.assertIn("t-eng", body)

    def test_engagement_and_findings(self):
        code, body = self._get("/e/t-eng")
        self.assertEqual(code, 200)
        self.assertIn("Gate ledger", body)
        code, body = self._get("/e/t-eng/findings")
        self.assertEqual(code, 200)
        self.assertIn("reentrancy-no-eth", body)


if __name__ == "__main__":
    import unittest
    unittest.main()
