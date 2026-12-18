"""The checks every gate shares: one complete run, at the pinned commit, on the
pinned toolchain, with every tool exit accounted for. Stage 1's fixture stands in
for any stage; these checks do not depend on the stage."""
import argparse
import contextlib
import io
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import docker, engagement as eng_mod, evidence as ev, gatecore, main as cli, sig, spec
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

    def test_file_added_to_the_run_after_seal_is_no_go(self):
        """A run's artifacts are the set the runner sealed. Until 2026-12-18 one more on
        disk was never noticed: only the sealed names were looked at."""
        def add(d):
            (d / "extra.json").write_text("{}")
            (d / "late").mkdir()
            (d / "late" / "out.txt").write_text("written after the seal\n")
        v = self.verdict(after_seal=add)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("run.seal", failed_ids(v))
        detail = next(c.detail for c in v.checks if c.id == "run.seal")
        self.assertIn("extra.json: added after seal", detail)
        self.assertIn("late/out.txt: added after seal", detail)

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

    def test_the_retired_import_method_is_refused_like_any_other(self):
        """Until 2026-12-18 a run whose work record said import-legacy was a dry run at
        best, and passed the copy check. `hacvsp import-legacy` is gone with that branch:
        the method is refused by name, as any other is."""
        eng = Engagement(self.root / "imported")
        run_id = eng.run(STAGE, GOOD, tools=[dict(support.OK_TOOL)], allow=("import-legacy",),
                         work={"method": "import-legacy", "path": None, "files": 9})
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("run.work: the run's work copy is not one this gate reads", self.text(verdict))
        self.assertIn("its method is 'import-legacy', not 'checkout-index'", self.text(verdict))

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
                self.assertEqual(verdict.details["compiler"], {"used": ["0.8.38"], "carried": gatecore.carried_compilers()})

    def test_a_compiler_the_image_does_not_carry_is_no_go_in_every_stage_that_sealed_the_build(self):
        """Captured 2026-12-14: forge builds with whatever foundry.toml names, and fetched
        0.8.37 for a repository that named it."""
        for stage in BUILD_STAGES:
            with self.subTest(stage=stage):
                verdict = self.verdict_of(stage, self.built_by(stage, "0.8.37"))
                self.assertEqual(verdict.decision(), "NO_GO")
                carried = gatecore.carried_compilers()
                self.assertIn(f"build.compiler: compiled with solc 0.8.37; the tools image "
                              f"carries {', '.join(carried)}", self.said(verdict))
                self.assertEqual(verdict.details["compiler"], {"used": ["0.8.37"], "carried": carried})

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
        """The owner, 2026-12-14: the pins are the one place that says which compilers the
        tools image carries. The toolchain record says what the pins say, not the reverse."""
        with mock.patch.object(ev, "toolchain", return_value={**TOOLCHAIN, "solc": "0.9.0"}):
            self.assertEqual(gatecore.carried_compilers(), [c["version"] for c in spec.compilers()])
        table = {**spec.load_pins(), "SOLC_VERSION": "0.8.37", "SOLC_VERSIONS": "0.8.37 0.9.0",
                 "SOLC_0_8_37_COMMIT": "commit.00000000", "SOLC_0_8_37_SHA256": "0" * 64,
                 "SOLC_0_9_0_COMMIT": "commit.11111111", "SOLC_0_9_0_SHA256": "1" * 64}
        with mock.patch.object(spec, "load_pins", return_value=table):
            self.assertEqual(gatecore.carried_compilers(), ["0.8.37", "0.9.0"])

    def test_a_table_with_a_line_missing_fails_the_gate_naming_the_line(self):
        """The pin says the image carries 0.8.38 and gives no hash for it: no verdict reads
        a toolchain from it."""
        said = "SOLC_0_8_38_SHA256 is missing, and SOLC_VERSIONS lists 0.8.38"
        fixture = FIXTURES[2]
        eng, run_id = self.build(2, fixture["run"], tools=fixture.get("tools"),
                                 params=fixture.get("params"), **fixture.get("eng", {}))
        # The gate's own entry point: the fixture's fake of the toolchain record is not in play.
        with mock.patch.object(spec, "compilers", side_effect=ValueError(said)), \
                mock.patch.object(ev, "toolchain", side_effect=ValueError(said)):
            verdict = gatecore.evaluate_engagement(eng.dir, 2, run_id)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn(f"build.compiler: docker/pins.env does not name the compilers the tools "
                      f"image carries whole: {said}", self.said(verdict))
        self.assertIn(f"toolchain.pinned: docker/pins.env does not name the compilers the "
                      f"tools image carries whole: {said}", self.said(verdict))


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


class DoctorCompilers(unittest.TestCase):
    """The compilers the tools image carries are the pin's table (D65, the solc pull
    request). Doctor refuses a table with a line missing, as it refuses an unfrozen pin."""

    def failures(self):
        said = "SOLC_0_8_38_SHA256 is missing, and SOLC_VERSIONS lists 0.8.38"
        with mock.patch.object(spec, "compilers", side_effect=ValueError(said)):
            return [f for f in docker.doctor(allow_unpinned=True, allow_missing_images=True)
                    if "compilers" in f]

    def test_a_table_with_a_line_missing_is_refused_naming_the_line(self):
        said = self.failures()
        self.assertEqual(len(said), 1, said)
        self.assertIn("docker/pins.env does not name the compilers the tools image carries whole", said[0])
        self.assertIn("SOLC_0_8_38_SHA256 is missing", said[0])


class FakeDocker:
    """Answers the commands doctor runs, without Docker. The probe container's file is
    made by the test's own user, so a test says which uid to read it as."""

    def __init__(self, probe_fails: bool = False):
        self.pins = support.spec.load_pins()
        self.probe_fails = probe_fails
        self.calls: list[list[str]] = []
        self.probe_dir: Path | None = None

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        if cmd[1] == "info":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[1:3] == ["image", "inspect"]:
            wanted = {self.pins.get("TOOLS_IMAGE"): self.pins.get("TOOLS_IMAGE_DIGEST"),
                      self.pins.get("KONTROL_IMAGE"): self.pins.get("KONTROL_IMAGE_DIGEST")}
            if cmd[3] in wanted and wanted[cmd[3]] not in (None, "UNPINNED"):
                return subprocess.CompletedProcess(cmd, 0, wanted[cmd[3]] + "\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", "No such image")
        if cmd[1] == "run":
            self.probe_dir = Path(cmd[cmd.index("--volume") + 1].split(":")[0])
            if self.probe_fails:
                return subprocess.CompletedProcess(cmd, 125, "", "docker: Error response from daemon: denied")
            (self.probe_dir / "owner").write_text("")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"nothing in doctor runs {cmd}")


OTHER = (65534, 65534)
OWN = (os.geteuid(), os.getegid())


class DoctorContainersUid(unittest.TestCase):
    """Plan: the owner ruled on 2026-12-14 that doctor detects a host where the
    containers run as another uid than the CLI and "should give the user all the info
    they'll need". Captured on such a host that day: what the containers wrote showed as
    owned by 65534, every stage failed at its first write under umask 0022, and Stage 14
    failed on the engagement's own directories even under umask 0."""

    def setUp(self):
        self.reset()
        self.addCleanup(self.reset)

    @staticmethod
    def reset():
        docker._identity.update(asked=False, who=None, problem=None)

    def failures(self, who, umask: int = 0o022, probe_fails: bool = False, **flags):
        old = os.umask(umask)
        self.addCleanup(os.umask, old)
        fake = FakeDocker(probe_fails)
        with mock.patch.object(docker.subprocess, "run", side_effect=fake), \
             mock.patch.object(docker, "_owner", return_value=who), \
             mock.patch.object(sig, "cast_status", return_value=("1.9.0", None)):
            found = docker.doctor(allow_unpinned=True, **flags)
        return [f for f in found if "cast" not in f], fake

    def test_the_probe_container_has_no_network_and_leaves_nothing_behind(self):
        _, fake = self.failures(OTHER)
        probe = next(c for c in fake.calls if c[1] == "run")
        self.assertEqual(probe[probe.index("--network") + 1], "none")
        self.assertIn("--read-only", probe)
        self.assertEqual(probe[probe.index("--entrypoint") + 1], "/bin/sh")
        self.assertIn(support.spec.load_pins()["TOOLS_IMAGE"], probe)
        self.assertFalse(fake.probe_dir.exists(), "the probe's directory stayed")

    def test_another_uid_under_a_umask_that_closes_the_directories_fails_doctor(self):
        said, _ = self.failures(OTHER, umask=0o022)
        self.assertEqual(len(said), 1)
        for needed in ("the tools image's containers write as uid 65534 (gid 65534)",
                       f"the CLI runs as uid {os.geteuid()} (gid {os.getegid()})",
                       "This shell's umask is 0022",
                       "the directory each run makes, its copy of the checkout and its scratch",
                       "would fail at its first write",
                       "Start the CLI from a shell with `umask 0`",
                       "chmod a+rwX engagements/<slug> engagements/<slug>/artifacts",
                       "docs/OPERATIONS.md, section 8"):
            with self.subTest(needed=needed):
                self.assertIn(needed, said[0])

    def test_the_cli_s_own_uid_raises_no_failure(self):
        self.assertEqual(self.failures(OWN)[0], [])

    def test_another_uid_under_umask_0_raises_no_failure_there(self):
        """The engagement's own directories are then the stage check's to judge."""
        self.assertEqual(self.failures(OTHER, umask=0o000)[0], [])

    def test_a_probe_that_cannot_answer_fails_doctor_and_says_why(self):
        said, _ = self.failures(OTHER, probe_fails=True)
        self.assertEqual(len(said), 1)
        self.assertIn("cannot say which uid the tools image's containers write as", said[0])
        self.assertIn("could not write a file on this host", said[0])
        self.assertIn("denied", said[0])

    def test_doctor_does_not_probe_when_the_images_were_not_checked(self):
        said, fake = self.failures(OTHER, allow_missing_images=True)
        self.assertEqual(said, [])
        self.assertFalse([c for c in fake.calls if c[1] == "run"])

    def test_a_container_of_the_cli_s_primary_group_needs_only_the_group_bits(self):
        """umask 0007 closes a directory to others and leaves it to the group."""
        self.assertEqual(self.failures((65534, os.getegid()), umask=0o007)[0], [])
        if os.getegid() != 65534:
            said, _ = self.failures(OTHER, umask=0o007)
            self.assertEqual(len(said), 1)
            self.assertIn("This shell's umask is 0007", said[0])

    def test_the_hint_names_the_host_and_both_settings(self):
        """Docker is answered by the fake, as its neighbours answer it: until 2026-12-18
        this one ran a real probe container, and errored on a machine without Docker."""
        with mock.patch.object(docker.subprocess, "run", side_effect=FakeDocker()), \
                mock.patch.object(docker, "_owner", return_value=OTHER):
            old = os.umask(0o022)
            self.addCleanup(os.umask, old)
            docker._identity.update(asked=False)
            said = docker.host_hint()
        self.assertIn("the tools image's containers write as uid 65534 (gid 65534), and the CLI runs as "
                      f"uid {os.geteuid()}", said)
        self.assertIn("this shell's umask is 0022: start the CLI from a shell with `umask 0`", said)
        self.assertIn("once, before Stage 14: chmod a+rwX engagements/<slug> engagements/<slug>/artifacts", said)
        with mock.patch.object(docker.subprocess, "run", side_effect=FakeDocker()), \
                mock.patch.object(docker, "_owner", return_value=OTHER):
            old = os.umask(0o000)
            self.addCleanup(os.umask, old)
            docker._identity.update(asked=False)
            self.assertIn("this shell's umask is 0000, which is what the stages need", docker.host_hint())
        with mock.patch.object(docker, "_owner", return_value=OWN):
            docker._identity.update(asked=False)
            self.assertIsNone(docker.host_hint())
        with mock.patch.object(docker, "_run_probe", return_value=(None, "docker is down")):
            docker._identity.update(asked=False)
            self.assertIsNone(docker.host_hint())


class StageDirectories(support.FixtureCase):
    """Before any run record is made, the CLI asks whether the stage's container can
    reach what it must write in the engagement, by the modes of the directories that
    are there. `hacvsp audit` copies the engagement from the template, 0755 here."""

    def setUp(self):
        super().setUp()
        self.eng = Engagement(self.root / "e")
        self.dir = self.eng.dir
        # The template's modes, whatever umask the test's shell has.
        for path in (self.dir, self.dir / "artifacts"):
            path.chmod(0o755)

    def test_only_a_container_s_primary_gid_opens_the_group_bits(self):
        """Captured 2026-12-14: the CLI user belonged to gid 65534 among its supplementary
        groups, and the containers wrote as 65534. A 0775 directory looked open to them by
        its group bits, and Stage 14's first real run failed on it."""
        if os.getegid() == 65534:
            self.skipTest("the CLI's primary group is 65534 on this host")
        for path in (self.dir, self.dir / "artifacts"):
            path.chmod(0o775)
        of_its_group = (os.geteuid() + 1, self.dir.stat().st_gid)
        self.assertEqual(docker.stage_directories(self.dir, 14, of_its_group), [])
        self.assertEqual(docker.stage_directories(self.dir, 14, OTHER),
                         [(self.dir, True), (self.dir / "artifacts", True)])

    def test_every_stage_that_only_passes_through_is_fine_with_the_templates_modes(self):
        for n in range(1, 14):
            with self.subTest(stage=n):
                self.assertEqual(docker.stage_directories(self.dir, n, OTHER), [])

    def test_stage_14_needs_the_engagement_root_and_artifacts_writable(self):
        self.assertEqual(docker.stage_directories(self.dir, 14, OTHER), [(self.dir, True), (self.dir / "artifacts", True)])

    def test_the_cli_s_own_uid_is_never_blocked(self):
        for n in range(1, 15):
            with self.subTest(stage=n):
                self.assertEqual(docker.stage_directories(self.dir, n, OWN), [])

    def test_stage_12_is_judged_as_any_other_uid(self):
        """Its container runs as the Kontrol image's uid, a third one."""
        self.assertEqual(docker.stage_directories(self.dir, 12, OWN), [])
        (self.dir / "artifacts").chmod(0o700)
        self.assertEqual(docker.stage_directories(self.dir, 12, OWN), [(self.dir / "artifacts", False)])

    def test_no_identity_no_answer(self):
        (self.dir / "artifacts").chmod(0o700)
        self.assertEqual(docker.stage_directories(self.dir, 14, None), [])


class StageStopsBeforeTheRun(support.FixtureCase):
    def setUp(self):
        super().setUp()
        self.eng = Engagement(self.root / "e")
        self.args = argparse.Namespace(stage=14, engagement="demo", force=True, no_doctor=True,
                                       allow_unpinned=False, detach=False)
        self.stderr = io.StringIO()

    def stage(self) -> None:
        with mock.patch.object(eng_mod, "ENGAGEMENTS", self.root / "e" / "engagements"), \
             mock.patch.object(cli.evidence, "target_state", return_value={"commit": COMMIT, "clean": True, "ignored": ""}), \
             mock.patch.object(docker, "container_identity", return_value=(OTHER, None)), \
             contextlib.redirect_stderr(self.stderr):
            cli.cmd_stage(self.args)

    def test_stage_14_stops_before_any_run_record_and_names_the_chmod(self):
        """The first real run on 2026-12-14 failed inside Stage 14's container instead,
        after thirteen stages, with PermissionError on /engagement/AUDIT_REPORT.md."""
        with self.assertRaises(SystemExit):
            self.stage()
        said = self.stderr.getvalue()
        self.assertIn("stage 14 cannot write in this engagement on this host", said)
        self.assertIn("needs write and search there", said)
        self.assertIn("Run: chmod a+rwX " + " ".join(
            _ for _ in (str(self.eng.dir), str(self.eng.dir / "artifacts"))), said)
        self.assertFalse((self.eng.dir / "artifacts" / "runs").exists(), "a run record was made")

    def test_once_they_are_writable_the_stage_proceeds_to_its_run(self):
        for path in (self.eng.dir, self.eng.dir / "artifacts"):
            path.chmod(path.stat().st_mode | stat.S_IRWXO)
        with mock.patch.object(cli.evidence, "start", side_effect=RuntimeError("reached the run")):
            with self.assertRaisesRegex(RuntimeError, "reached the run"):
                self.stage()


if __name__ == "__main__":
    unittest.main()
