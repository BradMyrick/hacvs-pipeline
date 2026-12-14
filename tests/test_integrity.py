"""The checks every gate shares: one complete run, at the pinned commit, on the
pinned toolchain, with every tool exit accounted for. Stage 1's fixture stands in
for any stage; these checks do not depend on the stage."""
import tempfile
import unittest
from pathlib import Path

import support
from hacvsp import evidence as ev
from support import COMMIT, TOOLCHAIN, Engagement, evaluate, failed_ids
from test_gates import FIXTURES

STAGE = 1
GOOD = FIXTURES[STAGE]["run"]


class Integrity(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def verdict(self, files=None, tools=None, current=None, **kw):
        """Build a run with `kw`, then evaluate it against `current` (the pins of
        the machine judging it, TOOLCHAIN by default)."""
        eng = Engagement(self.root)
        run_id = eng.run(STAGE, files if files is not None else GOOD,
                         tools if tools is not None else [dict(support.OK_TOOL)], **kw)
        return evaluate(eng, STAGE, run_id, toolchain=current or TOOLCHAIN)

    def test_completed_run_is_go(self):
        self.assertEqual(self.verdict().decision(), "GO")

    def test_failed_run_is_no_go(self):
        v = self.verdict(outcome="failed", runner_exit=1)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertTrue({"run.completed", "run.runner_exit"} <= failed_ids(v))

    def test_running_run_is_no_go(self):
        v = self.verdict(outcome="running")
        self.assertEqual(v.decision(), "NO_GO")
        self.assertTrue({"run.completed", "run.seal"} <= failed_ids(v))

    def test_artifact_changed_after_seal_is_no_go(self):
        def tamper(d):
            (d / "trivy-results.json").write_text("{}")
        v = self.verdict(after_seal=tamper)
        self.assertIn("run.seal", failed_ids(v))

    def test_unsealed_file_cannot_be_read(self):
        def add(d):
            (d / "extra.json").write_text("{}")
        eng = Engagement(self.root)
        run_id = eng.run(STAGE, GOOD, after_seal=add)
        run = ev.open_run(eng.dir, STAGE, run_id)
        self.assertFalse(run.has("extra.json"))
        with self.assertRaises(ev.EvidenceError):
            run.path("extra.json")

    def test_other_commit_is_no_go(self):
        v = self.verdict(commit="d" * 40)
        self.assertIn("run.commit", failed_ids(v))

    def test_other_toolchain_is_no_go(self):
        """The run was made on another image than the one judging it."""
        other = dict(TOOLCHAIN, tools_image_digest="sha256:" + "c" * 64)
        v = self.verdict(toolchain=other)
        self.assertEqual(failed_ids(v), {"run.toolchain"})

    def test_unpinned_toolchain_is_no_go(self):
        for key in ("tools_image_digest", "kontrol_image_digest"):
            with self.subTest(key=key):
                v = self.verdict(current=dict(TOOLCHAIN, **{key: "UNPINNED"}))
                self.assertIn("toolchain.pinned", failed_ids(v))

    def test_dirty_checkout_before_is_no_go(self):
        self.assertIn("run.tree_clean_before", failed_ids(self.verdict(tree_clean_before=False)))

    def test_dirty_checkout_after_is_no_go(self):
        self.assertIn("run.tree_clean_after", failed_ids(self.verdict(tree_clean_after=False)))

    def test_failed_tool_without_a_reason_is_no_go(self):
        tools = [{"name": "solhint", "exit": 1, "seconds": 1.0, "tolerated": False, "reason": ""}]
        self.assertIn("tool:solhint", failed_ids(self.verdict(tools=tools)))

    def test_tolerated_tool_without_a_reason_is_no_go(self):
        tools = [{"name": "solhint", "exit": 1, "seconds": 1.0, "tolerated": True, "reason": ""}]
        self.assertIn("tool:solhint", failed_ids(self.verdict(tools=tools)))

    def test_tolerated_tool_with_a_reason_is_go(self):
        tools = [{"name": "slither", "exit": 1, "seconds": 1.0, "tolerated": True,
                  "reason": "findings present; the gate reads the report"}]
        v = self.verdict(tools=tools)
        self.assertEqual(v.decision(), "GO", v.failures)

    def test_no_tool_recorded_is_no_go(self):
        self.assertIn("run.tools.recorded", failed_ids(self.verdict(tools=[])))

    def test_escape_flag_is_dry_run(self):
        v = self.verdict(allow=("HACVSP_ALLOW_EXAMPLE",))
        self.assertEqual(v.decision(), "DRY_RUN")
        self.assertTrue(v.dry_run)

    def test_escape_flag_does_not_hide_a_failure(self):
        v = self.verdict(allow=("HACVSP_ALLOW_EXAMPLE",), commit="e" * 40)
        self.assertEqual(v.decision(), "NO_GO")

    def test_unknown_runner_exit_on_a_completed_run_is_go_and_says_so(self):
        """A detached run whose container exit was never observed relies on the
        runner's own completion marker. That is a warning, never a silent pass."""
        v = self.verdict(runner_exit=None)
        self.assertEqual(v.decision(), "GO")
        self.assertIn("run.runner_exit_observed", v.warnings[0])
        self.assertIn("completion marker", v.warnings[0])

    def test_nonzero_runner_exit_is_no_go(self):
        self.assertIn("run.runner_exit", failed_ids(self.verdict(runner_exit=3)))

    def test_unsupported_profile_is_no_go(self):
        eng = Engagement(self.root)
        with self.assertRaises(ev.EvidenceError):
            eng.run(STAGE, GOOD, profile="quick")


class DoctorWords(support.FixtureCase):
    def test_doctor_says_when_it_did_not_look_at_the_images(self):
        """`make build` runs doctor with --allow-missing-images. Its GO line
        used to say "image digests match", which it had not checked."""
        import argparse
        import contextlib
        import io
        from unittest import mock
        from hacvsp import docker, main
        for skipped in (True, False):
            with self.subTest(allow_missing_images=skipped):
                said = io.StringIO()
                args = argparse.Namespace(allow_unpinned=False, allow_missing_images=skipped)
                with mock.patch.object(docker, "doctor", return_value=[]), \
                        contextlib.redirect_stdout(said):
                    main.cmd_doctor(args)
                self.assertIn("images were not checked" if skipped else "image digests match",
                              said.getvalue())
                self.assertNotIn("image digests match" if skipped else "images were not checked",
                                 said.getvalue())


class DoctorCast(unittest.TestCase):
    """Plan D8: doctor fails if host `cast` is missing or not the pinned Foundry version,
    and D12: one cast version signs and verifies. `cast` is the only signing and
    verification path the pipeline has (lib/hacvsp/sig.py)."""

    def cast_failures(self, found):
        from unittest import mock
        from hacvsp import docker, sig
        status = (found, None) if found else (None, "'cast' is not on the PATH")
        with mock.patch.object(sig, "cast_status", return_value=status):
            said = docker.doctor(allow_unpinned=True, allow_missing_images=True)
        return [f for f in said if "cast" in f]

    def test_without_cast_doctor_fails_and_says_what_cast_is_for(self):
        said = self.cast_failures(None)
        self.assertEqual(len(said), 1)
        self.assertIn("'cast' is not on the PATH", said[0])
        self.assertIn("Signing and every signature check need cast 1.9.0", said[0])

    def test_a_cast_of_another_version_fails_and_names_both(self):
        for found in ("1.8.0", "1.10.0", "2.0.0"):
            with self.subTest(found=found):
                said = self.cast_failures(found)
                self.assertEqual(len(said), 1)
                self.assertIn(f"cast version {found} is not the pinned 1.9.0", said[0])

    def test_the_pinned_cast_raises_no_failure(self):
        self.assertEqual(self.cast_failures("1.9.0"), [])

    def test_the_pin_is_the_pinned_foundry_version(self):
        from hacvsp import sig
        self.assertEqual(sig.pinned_cast(), support.spec.load_pins()["FOUNDRY_VERSION"].lstrip("v"))


if __name__ == "__main__":
    unittest.main()
