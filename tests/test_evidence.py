"""The evidence module: where a run lives, what the seal covers, what publishing
copies, and how a detached run is brought up to date."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import evidence as ev
from support import Engagement
from test_gates import FIXTURES


class Evidence(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.eng = Engagement(self.root)

    def tearDown(self):
        self._tmp.cleanup()

    def test_run_id_cannot_escape_the_runs_directory(self):
        for bad in ("../demo", "/etc", "19990101T000000Z-s01-", "x" * 40, ""):
            with self.subTest(run_id=bad), self.assertRaises(ev.EvidenceError):
                ev.run_dir(self.eng.dir, bad)
        self.assertEqual(ev.stage_of_run_id("19990101T000000Z-s07-a1b2c3"), 7)
        self.assertIsNone(ev.stage_of_run_id("not-a-run"))

    def test_the_seal_covers_every_output_and_the_tool_log(self):
        run_id = self.eng.run(1, FIXTURES[1]["run"])
        meta = ev.load_meta(self.eng.dir, run_id)
        self.assertEqual(meta["status"], "completed")
        self.assertIn(ev.TOOLS, meta["artifacts"])
        self.assertEqual(set(meta["artifacts"]) - {ev.TOOLS}, set(FIXTURES[1]["run"]))
        self.assertEqual(ev.open_run(self.eng.dir, 3, run_id).verify_seal(), [])

    def test_a_run_with_an_unreadable_envelope_is_still_listed(self):
        run_id = self.eng.run(1, FIXTURES[1]["run"])
        d = ev.run_dir(self.eng.dir, run_id)
        (d / ev.META).write_text("{broken")
        runs = ev.list_runs(self.eng.dir, 1)
        self.assertEqual([r["run_id"] for r in runs], [run_id])
        self.assertTrue(runs[0]["error"])
        with self.assertRaises(ev.EvidenceError):
            ev.open_run(self.eng.dir, 1, run_id)

    def test_list_runs_filters_by_stage(self):
        a = self.eng.run(1, FIXTURES[1]["run"])
        b = self.eng.run(2, FIXTURES[2]["run"])
        self.assertEqual([r["run_id"] for r in ev.list_runs(self.eng.dir, 1)], [a])
        self.assertEqual([r["run_id"] for r in ev.list_runs(self.eng.dir, 2)], [b])
        self.assertEqual(ev.latest_run_id(self.eng.dir, 2), b)
        self.assertIsNone(ev.latest_run_id(self.eng.dir, 9))

    def test_finalize_marks_an_unfinished_run_failed_and_keeps_its_evidence(self):
        run_id = self.eng.run(4, FIXTURES[4]["run"], outcome="running")
        ev.finalize(self.eng.dir, run_id, runner_exit=137, tree_clean_after=False)
        meta = ev.load_meta(self.eng.dir, run_id)
        self.assertEqual(meta["status"], "failed")
        self.assertEqual(meta["runner_exit"], 137)
        self.assertFalse(meta["tree_clean_after"])
        self.assertEqual(set(meta["artifacts"]), set(FIXTURES[4]["run"]) | {ev.TOOLS})

    def test_publish_copies_the_go_run_and_records_it_per_stage(self):
        first = self.eng.run(1, FIXTURES[1]["run"])
        second = self.eng.run(2, FIXTURES[2]["run"])
        ev.publish(ev.open_run(self.eng.dir, 1, first))
        ev.publish(ev.open_run(self.eng.dir, 2, second))
        for rel in FIXTURES[1]["run"]:
            self.assertTrue((self.eng.dir / "artifacts" / rel).is_file(), rel)
        manifest = json.loads((self.eng.dir / "artifacts" / "PUBLISHED.json").read_text())
        self.assertEqual(manifest["stages"]["1"]["run_id"], first)
        self.assertEqual(manifest["stages"]["2"]["run_id"], second)
        self.assertNotIn(ev.TOOLS, manifest["stages"]["1"]["files"])

    def test_publish_refuses_an_unreadable_manifest(self):
        run_id = self.eng.run(2, FIXTURES[2]["run"])
        (self.eng.dir / "artifacts" / "PUBLISHED.json").write_text("{broken")
        with self.assertRaises(ev.EvidenceError):
            ev.publish(ev.open_run(self.eng.dir, 6, run_id))

    def test_a_later_go_publish_overwrites_the_earlier_view(self):
        later = copy.deepcopy(FIXTURES[2]["run"])
        later["builds.json"]["identical"] = True
        later["canonical-ast.json"] = {"sources": {"src/Vault.sol": {"id": 1},
                                                   "src/Token.sol": {"id": 2}}}
        self.eng.run(2, FIXTURES[2]["run"])
        second = self.eng.run(2, later)
        ev.publish(ev.open_run(self.eng.dir, 2, second))
        published = json.loads((self.eng.dir / "artifacts" / "canonical-ast.json").read_text())
        self.assertEqual(sorted(published["sources"]), ["src/Token.sol", "src/Vault.sol"])

    def test_refresh_leaves_a_run_alone_when_no_container_was_recorded(self):
        run_id = self.eng.run(5, FIXTURES[5]["run"], outcome="running")
        before = ev.load_meta(self.eng.dir, run_id)
        ev.refresh(self.eng.dir, run_id)
        self.assertEqual(ev.load_meta(self.eng.dir, run_id), before)

    def test_refresh_finalizes_a_detached_run_from_docker(self):
        run_id = self.eng.run(5, FIXTURES[5]["run"], outcome="completed", runner_exit=None)
        d = ev.run_dir(self.eng.dir, run_id)
        meta = ev.read_meta(d)
        meta["container_id"] = "abc123"
        meta["finalized"] = None
        ev.write_meta(d, meta)
        with mock.patch.object(ev, "docker_state", return_value={
                "status": "exited", "exit_code": 0, "finished_at": "2026-12-09T00:00:00Z"}), \
             mock.patch.object(ev, "target_state", return_value={"commit": support.COMMIT,
                                                                  "clean": True}):
            out = ev.refresh(self.eng.dir, run_id)
        self.assertEqual(out["runner_exit"], 0)
        self.assertTrue(out["tree_clean_after"])
        self.assertTrue(out["finalized"])

    def test_refresh_marks_a_run_whose_container_is_still_running(self):
        run_id = self.eng.run(5, FIXTURES[5]["run"], outcome="running")
        d = ev.run_dir(self.eng.dir, run_id)
        meta = ev.read_meta(d)
        meta["container_id"] = "abc123"
        ev.write_meta(d, meta)
        with mock.patch.object(ev, "docker_state", return_value={
                "status": "running", "exit_code": 0, "finished_at": "0001-01-01T00:00:00Z"}):
            out = ev.refresh(self.eng.dir, run_id)
        self.assertTrue(out["container_running"])
        self.assertEqual(out["status"], "running")


if __name__ == "__main__":
    unittest.main()
