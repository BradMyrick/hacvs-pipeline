"""The checks every gate shares: one complete run, at the pinned commit, on the
pinned toolchain, with every tool exit accounted for. Stage 1's fixture stands in
for any stage; these checks do not depend on the stage."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import evidence as ev, gatecore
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


class WorkCopy(unittest.TestCase):
    """Every stage that runs tools (1 to 12) records the disposable copy it ran in.
    Without that record a run may have run in the client's checkout."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._n = 0

    def tearDown(self):
        self._tmp.cleanup()

    def text(self, verdict) -> str:
        return " ".join(f"{c.id}: {c.detail}" for c in verdict.checks if not c.ok)

    def test_stages_1_to_12_need_the_record_and_13_and_14_do_not(self):
        for stage in range(1, 13):
            self._n += 1
            eng = Engagement(self.root / f"s{stage}")
            run_id = eng.run(stage, {}, tools=[dict(support.OK_TOOL)], work=False)
            verdict = evaluate(eng, stage, run_id)
            self.assertIn("run.work", failed_ids(verdict), stage)
            self.assertIn("the run records no work copy, so it may have run in the client's checkout",
                          self.text(verdict))
        for stage in (13, 14):
            self._n += 1
            eng = Engagement(self.root / f"s{stage}")
            run_id = eng.run(stage, {}, tools=[dict(support.OK_TOOL)])
            self.assertNotIn("run.work", {c.id for c in evaluate(eng, stage, run_id).checks})

    def test_a_good_record_passes_and_the_verdict_keeps_it(self):
        eng = Engagement(self.root / "good")
        run_id = eng.run(STAGE, GOOD, tools=[dict(support.OK_TOOL)])
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["work"]["path"], f"work/{run_id}")

    def test_a_record_that_is_not_this_run_s_copy_is_refused_and_names_why(self):
        for change, why in (
                ({"commit": "d" * 40}, "it was copied from dddddddddddd, not the run's commit cccccccccccc"),
                ({"path": "work/another-run"}, "it was made for run"),
                ({"run_id": "20261214T000000Z-s01-aaaaaa"}, "not work/"),
                ({"files": 0}, "it holds 0 files"),
                ({"files": "7"}, "it holds '7' files"),
                ({"method": "git-archive"}, "its method is 'git-archive', not 'checkout-index'"),
                ({"submodules": None}, "it says nothing about submodules"),
                ({"target_dir": None}, "its target directory is None, which is not a path inside the copy"),
                ({"target_dir": "/etc"}, "its target directory is '/etc', which is not a path inside the copy"),
                ({"target_dir": "../another-run"}, "its target directory is '../another-run', which is not a path"),
                ({"target_dir": "packages//protocol"}, "its target directory is 'packages//protocol', which is not a path"),
                ({"target_dir": 5}, "its target directory is 5, which is not a path inside the copy"),
        ):
            with self.subTest(change=change):
                self._n += 1
                eng = Engagement(self.root / f"bad{self._n}")
                run_id = eng.run(STAGE, GOOD, tools=[dict(support.OK_TOOL)], work=change)
                verdict = evaluate(eng, STAGE, run_id)
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertIn("run.work: the run's work copy is not one this gate reads", self.text(verdict))
                self.assertIn(why, self.text(verdict))

    def test_an_imported_run_records_its_method_and_is_still_a_dry_run(self):
        eng = Engagement(self.root / "imported")
        run_id = eng.run(STAGE, GOOD, tools=[dict(support.OK_TOOL)], allow=("import-legacy",),
                         work={"method": "import-legacy", "path": None, "files": 9})
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "DRY_RUN", verdict.failures)
        run_id = eng.run(STAGE, GOOD, tools=[dict(support.OK_TOOL)], allow=("import-legacy",),
                         work={"method": "import-legacy", "path": None, "commit": "e" * 40})
        self.assertIn("the imported run is not for this commit: it was copied from eeeeeeeeeeee",
                      self.text(evaluate(eng, STAGE, run_id)))

    def test_a_dirty_checkout_after_the_run_is_named(self):
        eng = Engagement(self.root / "dirty")
        run_id = eng.run(STAGE, GOOD, tools=[dict(support.OK_TOOL)], tree_clean_after=False,
                         changes=["the paths git lists as untracked or ignored differ after the run: !! out/"])
        said = self.text(evaluate(eng, STAGE, run_id))
        self.assertIn("run.tree_clean_after: the client checkout was changed by the run, or was not "
                      "checked after it: the paths git lists as untracked or ignored differ after the "
                      "run: !! out/", said)


BUILD_STAGES = (2, 9, 10, 11, 12)
NO_BUILD_STAGES = (1, 3, 4, 5, 6, 7, 8)


class BuildCompiler(support.FixtureCase):
    """The check every gate shares on the compiler of a sealed build (D64, the owner's
    "whatever is best" of 2026-12-14). Stages 2, 9, 10, 11 and 12 seal build-info, and
    each judges bytecode, so each refuses a compiler the tools image does not carry and
    keeps the compiler in its verdict. Until this check only stages 2 and 12 did, and the
    other three judged bytecode without naming what compiled it."""

    def verdict_of(self, stage: int, files=None):
        fixture = FIXTURES[stage]
        eng, run_id = self.build(stage, files if files is not None else fixture["run"],
                                 tools=fixture.get("tools"), params=fixture.get("params"),
                                 **fixture.get("eng", {}))
        return evaluate(eng, stage, run_id)

    def built_by(self, stage: int, version: str):
        rel = next(k for k in FIXTURES[stage]["run"] if k.startswith("out/build-info/"))
        text = FIXTURES[stage]["run"][rel]
        assert '"solcVersion":"0.8.38"' in text
        return {**FIXTURES[stage]["run"], rel: text.replace('"solcVersion":"0.8.38"', f'"solcVersion":"{version}"')}

    def said(self, verdict) -> str:
        return " | ".join(f"{c.id}: {c.detail}" for c in verdict.checks if not c.ok)

    def test_every_stage_that_seals_a_build_passes_with_the_carried_compiler_and_keeps_it(self):
        for stage in BUILD_STAGES:
            with self.subTest(stage=stage):
                verdict = self.verdict_of(stage)
                self.assertEqual(verdict.decision(), "GO", verdict.failures)
                self.assertTrue(next(c for c in verdict.checks if c.id == "build.compiler").ok)
                self.assertEqual(verdict.details["compiler"], {"used": ["0.8.38"], "carried": ["0.8.38"]})

    def test_a_compiler_the_image_does_not_carry_is_no_go_in_every_stage_that_sealed_the_build(self):
        """Captured 2026-12-14: forge builds with whatever foundry.toml names, and fetched
        0.8.37 for a repository that named it."""
        for stage in BUILD_STAGES:
            with self.subTest(stage=stage):
                verdict = self.verdict_of(stage, self.built_by(stage, "0.8.37"))
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertIn("build.compiler: compiled with solc 0.8.37; the tools image carries 0.8.38",
                              self.said(verdict))
                self.assertEqual(verdict.details["compiler"], {"used": ["0.8.37"], "carried": ["0.8.38"]})

    def test_a_build_info_that_records_no_compiler_is_no_go(self):
        rel = next(k for k in FIXTURES[9]["run"] if k.startswith("out/build-info/"))
        text = FIXTURES[9]["run"][rel].replace('"solcVersion":"0.8.38"', '"solcRemoved":"0.8.38"')
        verdict = self.verdict_of(9, {**FIXTURES[9]["run"], rel: text})
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("does not record solcVersion", self.said(verdict))

    def test_a_run_that_sealed_no_build_has_no_compiler_check(self):
        for stage in NO_BUILD_STAGES:
            with self.subTest(stage=stage):
                verdict = self.verdict_of(stage)
                self.assertNotIn("build.compiler", {c.id for c in verdict.checks})
                self.assertNotIn("compiler", verdict.details)

    def test_the_carried_compilers_are_what_the_pins_name(self):
        with mock.patch.object(ev, "toolchain", return_value={**TOOLCHAIN, "solc": "0.9.0"}):
            self.assertEqual(gatecore.carried_compilers(), ["0.9.0"])
        with mock.patch.object(ev, "toolchain", return_value={**TOOLCHAIN, "solc": ""}):
            self.assertEqual(gatecore.carried_compilers(), [])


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
