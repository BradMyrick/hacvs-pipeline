"""Tests for stages/_lib.sh, docker.run_stage run lifecycle, and evidence.import_legacy."""
import json
import os
import stat
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import docker, evidence as ev, workcopy
from support import COMMIT, TOOLCHAIN, Engagement, evaluate
from test_gates import FIXTURES

ROOT = Path(__file__).resolve().parents[1]
LIB_SH = ROOT / "stages" / "_lib.sh"


class RunnerLibSh(support.FixtureCase):
    def _start_run(self, eng: Engagement, stage: int = 4) -> tuple[str, Path]:
        with mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN):
            meta = ev.start(eng.dir, stage, commit=COMMIT, tree_clean=True,
                            profile="audit", mode="enforce")
        run_id = meta["run_id"]
        return run_id, ev.run_dir(eng.dir, run_id)

    def _run_bash(self, eng: Engagement, script: str, env_extra: dict | None = None):
        env = dict(os.environ)
        env["ENGAGEMENT_DIR"] = str(eng.dir)
        env["PIPELINE_ROOT"] = str(ROOT)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

    def test_unset_run_id_fails_closed(self):
        eng = Engagement(self.root / "no-run-id")
        res = self._run_bash(
            eng,
            f'unset HACVSP_RUN_ID HACVSP_RUN_DIR; source "{LIB_SH}"; hacvsp_init 04',
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("HACVSP_RUN_ID is unset", res.stderr)

    def test_successful_script_marks_running_records_tools_and_seals_completed(self):
        eng = Engagement(self.root / "ok-run")
        run_id, rdir = self._start_run(eng, 4)
        script = f'''
source "{LIB_SH}"
hacvsp_init 04
run_tool demo-ok true
run_tool_tolerate demo-warn "expected findings" false || true
record_command "$ART/cmd.json" hevm test --prefix test_Proof
echo '{{"ok": true}}' > "$ART/out.json"
'''
        res = self._run_bash(eng, script, {"HACVSP_RUN_ID": run_id, "HACVSP_RUN_DIR": str(rdir)})
        self.assertEqual(res.returncode, 0, res.stderr)
        meta = ev.read_meta(rdir)
        self.assertEqual(meta["status"], "completed")
        self.assertIn("out.json", meta["artifacts"])
        self.assertIn("cmd.json", meta["artifacts"])
        self.assertIn("tools.ndjson", meta["artifacts"])
        self.assertEqual(json.loads((rdir / "cmd.json").read_text()),
                         ["hevm", "test", "--prefix", "test_Proof"])
        tools = [json.loads(ln) for ln in (rdir / "tools.ndjson").read_text().splitlines() if ln.strip()]
        self.assertEqual(len(tools), 2)
        self.assertEqual((tools[0]["name"], tools[0]["exit"], tools[0]["tolerated"]), ("demo-ok", 0, False))
        self.assertEqual((tools[1]["name"], tools[1]["exit"], tools[1]["tolerated"], tools[1]["reason"]),
                         ("demo-warn", 1, True, "expected findings"))
        self.assertEqual(ev.Run(eng.dir, run_id).verify_seal(), [])

    def test_failed_script_seals_failed_and_preserves_partial_evidence(self):
        eng = Engagement(self.root / "fail-run")
        run_id, rdir = self._start_run(eng, 4)
        script = f'''
source "{LIB_SH}"
hacvsp_init 04
echo "partial" > "$ART/partial.txt"
fail "synthetic failure"
'''
        res = self._run_bash(eng, script, {"HACVSP_RUN_ID": run_id, "HACVSP_RUN_DIR": str(rdir)})
        self.assertEqual(res.returncode, 1)
        self.assertIn("FAIL: synthetic failure", res.stderr)
        meta = ev.read_meta(rdir)
        self.assertEqual(meta["status"], "failed")
        self.assertIn("partial.txt", meta["artifacts"])
        self.assertIn("stage-04-failures.txt", meta["artifacts"])

    def test_a_runner_that_needs_the_copy_is_refused_without_one(self):
        """The first run with the copy, 2026-12-14: the variable was not passed into
        the container, the runner stayed in /engagement, and only syft's own error
        stopped it. A stage that runs tools now says so by name."""
        eng = Engagement(self.root / "no-copy")
        run_id, rdir = self._start_run(eng, 4)
        script = f'source "{LIB_SH}"\nhacvsp_init 04 copy\necho reached\n'
        env = {"HACVSP_RUN_ID": run_id, "HACVSP_RUN_DIR": str(rdir)}
        env.pop("HACVSP_WORK_DIR", None)
        res = self._run_bash(eng, script, env)
        self.assertEqual(res.returncode, 1)
        self.assertIn("HACVSP_WORK_DIR is unset: this stage runs tools on a copy of the checkout "
                      "and was given none", res.stderr)
        self.assertNotIn("reached", res.stdout)
        self.assertEqual(ev.read_meta(rdir)["status"], "failed")

    def test_a_runner_refuses_a_work_copy_that_is_not_this_run_s(self):
        """A copy holds one commit's files. One made for another run would be run
        as if it were this run's, so the marker is read before anything else."""
        eng = Engagement(self.root / "work-marker")
        run_id, rdir = self._start_run(eng, 4)
        bare = eng.path("work/bare")
        bare.mkdir(parents=True)
        other = eng.path("work/other")
        other.mkdir(parents=True)
        (other / workcopy.MARKER).write_text(json.dumps({"run_id": "20261214T000000Z-s04-aaaaaa"}))
        mine = eng.path(f"work/{run_id}")
        mine.mkdir(parents=True)
        (mine / workcopy.MARKER).write_text(json.dumps(support.work_record(run_id)))
        scratch = eng.path("work/scratch/" + run_id)
        scratch.mkdir(parents=True)
        script = f'source "{LIB_SH}"\nhacvsp_init 04 copy\necho reached\n'
        base = {"HACVSP_RUN_ID": run_id, "HACVSP_RUN_DIR": str(rdir), "HACVSP_SCRATCH_DIR": str(scratch)}
        for label, workdir, want in (("no marker", bare, f"{workcopy.MARKER} is missing"),
                                     ("another run's copy", other, "was made for run '20261214T000000Z-s04-aaaaaa'")):
            with self.subTest(copy=label):
                res = self._run_bash(eng, script, {**base, "HACVSP_WORK_DIR": str(workdir)})
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(want, res.stderr)
                self.assertIn("is not this run's work copy", res.stderr)
                self.assertNotIn("reached", res.stdout)
                self.assertEqual(ev.read_meta(rdir)["status"], "failed")
        res = self._run_bash(eng, script, {**base, "HACVSP_WORK_DIR": str(mine)})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("reached", res.stdout)
        missing = eng.path("work/never-made")
        res = self._run_bash(eng, script, {**base, "HACVSP_WORK_DIR": str(missing)})
        self.assertEqual(res.returncode, 1)
        self.assertIn("is not a directory", res.stderr)
        # Scratch a stage keeps goes outside the copy, so a copy without it is refused too.
        for label, scratch_dir in (("no scratch directory", None), ("a scratch path that is no directory", str(mine / "nope"))):
            with self.subTest(scratch=label):
                extra = {} if scratch_dir is None else {"HACVSP_SCRATCH_DIR": scratch_dir}
                res = self._run_bash(eng, script, {"HACVSP_RUN_ID": run_id, "HACVSP_RUN_DIR": str(rdir),
                                                   "HACVSP_WORK_DIR": str(mine), **extra})
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn("HACVSP_SCRATCH_DIR names no directory: this stage keeps scratch outside "
                              "the copy and was given none", res.stderr)
                self.assertNotIn("reached", res.stdout)
                self.assertEqual(ev.read_meta(rdir)["status"], "failed")

    def test_a_suite_is_a_directory_with_a_test_file_in_it(self):
        """The scaffold ships test/differential/README.md. On 2026-12-14 the Stage 7
        runner took that directory for a suite, ran forge on no test, and the gate
        failed the stage."""
        eng = Engagement(self.root / "suites")
        repo = eng.path("repo")
        (repo / "test/differential").mkdir(parents=True)
        (repo / "test/differential/README.md").write_text("# Differential\n")
        (repo / "test/fork/deep").mkdir(parents=True)
        (repo / "test/fork/deep/Fork.t.sol").write_text("contract Fork {}\n")
        script = f'''
source "{LIB_SH}"
cd "{repo}"
suite_has_tests test/differential && echo "differential yes" || echo "differential no"
suite_has_tests test/fork && echo "fork yes" || echo "fork no"
suite_has_tests test/missing && echo "missing yes" || echo "missing no"
suite_has_tests test/differential/README.md && echo "file yes" || echo "file no"
'''
        res = self._run_bash(eng, script)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(),
                         ["differential", "no", "fork", "yes", "missing", "no", "file", "no"])

    def test_only_remappings_whose_target_exists_are_passed_and_the_rest_are_named(self):
        """gambit 1.0.6 stops in repair_remapping on a remapping whose target is
        missing. The scaffold's remappings.txt names libraries a project may not have."""
        eng = Engagement(self.root / "remappings")
        repo = eng.path("repo")
        (repo / "lib/forge-std/src").mkdir(parents=True)
        (repo / "remappings.txt").write_bytes(
            b"# a comment, and a line that ends like Windows writes it\r\n"
            b"\r\n"
            b"forge-std/=lib/forge-std/src/\r\n"
            b"@openzeppelin/=lib/openzeppelin-contracts/\n"
            b"  solady/=lib/solady/src/\n"
            b"ctx:solady/=lib/solady/src/")
        script = f'''
source "{LIB_SH}"
cd "{repo}"
remappings_for remappings.txt
echo "--- a project with no remappings.txt ---"
remappings_for no-such-file.txt
echo "exit $?"
'''
        res = self._run_bash(eng, script)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout,
                         "forge-std/=lib/forge-std/src/\n--- a project with no remappings.txt ---\nexit 0\n")
        said = res.stderr
        self.assertIn("remapping left out, its target is not in the checkout: "
                      "@openzeppelin/=lib/openzeppelin-contracts/", said)
        self.assertIn("remapping left out, its target is not in the checkout:   solady/=lib/solady/src/", said)
        self.assertIn("remapping left out, its target is not in the checkout: ctx:solady/=lib/solady/src/", said)
        self.assertEqual(said.count("remapping left out"), 3)


def volumes(cmd: list) -> list[str]:
    """The --volume arguments of a docker compose run command."""
    return [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--volume"]


class DockerRunStage(support.FixtureCase):
    """What a container can write is decided by docker.run_stage and nowhere in a
    runner: the engagement read-only, the run's own directory read-write, the run's
    copy of the checkout as /work, and the checkout itself read-only."""

    def setUp(self):
        super().setUp()
        self.eng = Engagement(self.root / "docker-run")
        self.metas = {}
        with mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN):
            for n in (1, 9, 12, 13, 14):
                self.metas[n] = ev.start(self.eng.dir, n, commit=COMMIT, tree_clean=True,
                                         profile="audit", mode="enforce")
        # The CLI makes and records a copy before it launches a stage that runs tools.
        for n in (1, 9, 12):
            run_id = self.metas[n]["run_id"]
            work = self.eng.dir / "work" / run_id
            work.mkdir(parents=True)
            (work / workcopy.MARKER).write_text(json.dumps(support.work_record(run_id)))
            ev.record_work(self.eng.dir, run_id, support.work_record(run_id))
        self.calls = []

        def fake_run(cmd, env=None, **kwargs):
            self.calls.append((list(cmd), dict(env or {})))
            return subprocess.CompletedProcess(cmd, 0, "abc123def456\n", "")

        patcher = mock.patch.object(docker.subprocess, "run", side_effect=fake_run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def launch(self, n: int, detach: bool = False):
        self.calls.clear()
        rc, cid = docker.run_stage(self.eng.dir, n, run_id=self.metas[n]["run_id"], detach=detach)
        (cmd, env), = self.calls
        return cmd, env, rc, cid

    def test_a_stage_that_runs_tools_gets_the_copy_read_write_and_the_checkout_read_only(self):
        checkout = (self.eng.dir / "target").resolve()
        for n in (1, 9, 12):
            with self.subTest(stage=n):
                run_id = self.metas[n]["run_id"]
                cmd, env, rc, cid = self.launch(n)
                self.assertEqual((rc, cid), (0, None))
                self.assertIn("--rm", cmd)
                self.assertEqual(cmd[-1], f"stage-{n:02d}")
                self.assertEqual(env["HACVSP_RUN_ID"], run_id)
                self.assertEqual(env["HACVSP_RUN_DIR"], f"/engagement/artifacts/runs/{run_id}")
                self.assertEqual(env["HACVSP_WORK_DIR"], "/work")
                self.assertEqual(env["HACVSP_SCRATCH_DIR"], "/scratch")
                self.assertEqual(sorted(volumes(cmd)), sorted([
                    f"{self.eng.dir}:/engagement:ro",
                    f"{self.eng.dir}/artifacts/runs/{run_id}:/engagement/artifacts/runs/{run_id}",
                    f"{self.eng.dir}/work/{run_id}:/work",
                    f"{self.eng.dir}/work/scratch/{run_id}:/scratch",
                    f"{checkout}:/target:ro",
                ]))
                self.assertTrue((self.eng.dir / "work" / "scratch" / run_id).is_dir())

    def test_nothing_of_the_engagement_is_writable_but_the_run_directory(self):
        """Every mount of a stage that runs tools, read one by one."""
        for n in (1, 12):
            cmd, env, _, _ = self.launch(n)
            for volume in volumes(cmd):
                if volume.startswith(f"{self.eng.dir}:/engagement:"):
                    self.assertTrue(volume.endswith(":ro"), volume)

    def test_a_stage_that_runs_tools_is_not_launched_without_a_recorded_copy(self):
        """No container is started, so nothing can run in the client's checkout
        by default. The copy must be recorded, and its directory must be there."""
        run_id = self.metas[1]["run_id"]
        meta = ev.load_meta(self.eng.dir, run_id)
        for label, record, why in (
                ("no record", None, "records no work copy to run stage in"),
                ("no directory named", {**support.work_record(run_id), "target_dir": "../" + run_id},
                 "records no work copy to run stage in"),
                ("a directory that is not there", {**support.work_record(run_id), "target_dir": "packages/protocol"},
                 "has no directory 'packages/protocol'"),
        ):
            with self.subTest(copy=label):
                meta["work"] = record
                ev.write_meta(ev.run_dir(self.eng.dir, run_id), meta)
                with self.assertRaisesRegex(ev.EvidenceError, why):
                    docker.run_stage(self.eng.dir, 1, run_id=run_id)
                self.assertEqual(self.calls, [], "docker was called")

    def test_an_engagement_made_with_subdir_gets_that_directory_as_work(self):
        """`hacvsp audit --subdir` points target/ at one directory of the clone.
        That directory is what the runners had as /target, so it is what they get
        as /work (captured 2026-12-14: from such a directory, git checkout-index
        writes the files at their path from the repository's root)."""
        run_id = self.metas[9]["run_id"]
        record = {**support.work_record(run_id), "target_dir": "packages/protocol"}
        project = self.eng.dir / "work" / run_id / "packages/protocol"
        project.mkdir(parents=True)
        ev.record_work(self.eng.dir, run_id, record)
        checkout = (self.eng.dir / "target").resolve()
        cmd, env, rc, _ = self.launch(9)
        self.assertEqual(rc, 0)
        self.assertEqual(env["HACVSP_WORK_DIR"], "/work")
        self.assertEqual(sorted(volumes(cmd)), sorted([
            f"{self.eng.dir}:/engagement:ro",
            f"{self.eng.dir}/artifacts/runs/{run_id}:/engagement/artifacts/runs/{run_id}",
            f"{project}:/work",
            f"{self.eng.dir}/work/scratch/{run_id}:/scratch",
            f"{checkout}:/target:ro",
        ]))

    def test_detached_runs_keep_their_container_for_inspection(self):
        cmd, env, rc, cid = self.launch(9, detach=True)
        self.assertEqual((rc, cid), (0, "abc123def456"))
        self.assertNotIn("--rm", cmd)
        self.assertIn("-d", cmd)
        updated = ev.load_meta(self.eng.dir, self.metas[9]["run_id"])
        self.assertEqual(updated["container_id"], "abc123def456")
        self.assertTrue(updated["container_running"])

    def test_stage_13_writes_nothing_but_its_run_directory_and_needs_no_copy(self):
        run_id = self.metas[13]["run_id"]
        cmd, env, _, _ = self.launch(13)
        self.assertNotIn("HACVSP_WORK_DIR", env)
        self.assertNotIn("HACVSP_SCRATCH_DIR", env)
        # The engagement holds copies for stages 1, 9 and 12: none of them is mounted.
        self.assertFalse([v for v in volumes(cmd) if f"{self.eng.dir}/work/" in v])
        self.assertEqual(sorted(volumes(cmd)), sorted([
            f"{self.eng.dir}:/engagement:ro",
            f"{self.eng.dir}/artifacts/runs/{run_id}:/engagement/artifacts/runs/{run_id}"]))

    def test_stage_14_writes_the_engagement_with_the_checkout_read_only_inside_it(self):
        """Stage 14 assembles the bundle at the engagement root."""
        checkout = (self.eng.dir / "target").resolve()
        cmd, env, _, _ = self.launch(14)
        self.assertNotIn("HACVSP_WORK_DIR", env)
        self.assertNotIn("HACVSP_SCRATCH_DIR", env)
        self.assertEqual(sorted(volumes(cmd)), sorted([
            f"{self.eng.dir}:/engagement", f"{checkout}:/engagement/target:ro"]))

    def test_stage_12_widens_permissions_on_its_run_directory_and_copy_only(self):
        run_id = self.metas[12]["run_id"]
        run_dir = self.eng.dir / "artifacts" / "runs" / run_id
        work = self.eng.dir / "work" / run_id
        meta = ev.load_meta(self.eng.dir, run_id)
        for path in (run_dir / "RUN.json", work / "foundry.toml", self.eng.dir / "engagement.json"):
            path.write_text("x")
            path.chmod(0o644)
        ev.write_meta(run_dir, meta)
        before = stat.S_IMODE((self.eng.dir / "engagement.json").stat().st_mode)
        cmd, env, _, _ = self.launch(12)
        self.assertEqual(env["KPROFILE_TELEMETRY_DISABLED"], "true")
        self.assertIn(f"{work}:/work", volumes(cmd))
        for path in (run_dir / "RUN.json", work / "foundry.toml"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o006, 0o006, path)
        self.assertEqual(stat.S_IMODE(work.stat().st_mode) & 0o007, 0o007, work)
        self.assertEqual(stat.S_IMODE((self.eng.dir / "engagement.json").stat().st_mode), before)


class ImportLegacy(support.FixtureCase):
    def test_import_legacy_is_dry_run_at_best_and_never_go(self):
        eng = Engagement(self.root / "legacy-import")
        # Write valid Stage 4 evidence at the old fixed artifacts/ path.
        for rel, content in FIXTURES[4]["run"].items():
            eng.write(f"artifacts/{rel}", content)
        with mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                mock.patch.object(ev, "target_state", return_value={"commit": COMMIT, "clean": True}):
            meta = ev.import_legacy(eng.dir, 4)
        self.assertEqual(meta["allow"], ["import-legacy"])
        self.assertEqual(meta["status"], "completed")
        v = evaluate(eng, 4, meta["run_id"])
        self.assertEqual(v.decision(), "DRY_RUN", v.failures)
        self.assertTrue(any("import-legacy" in r for r in v.dry_run), v.dry_run)

    def test_import_legacy_writes_the_handoff_a_v0_1_0_engagement_never_had(self):
        """A v0.1.0 engagement holds the audit alone. The importer writes the same record a
        run writes, so the audit is judged as a run's is and not refused for lacking it."""
        from hacvsp import handoff
        real = (support.ROOT / "tests" / "fixtures" / "event-audit-20261215" / handoff.AUDIT).read_text()
        eng = Engagement(self.root / "legacy-handoff")
        eng.write(f"artifacts/{handoff.AUDIT}", real)
        with mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                mock.patch.object(ev, "target_state", return_value={"commit": COMMIT, "clean": True}):
            meta = ev.import_legacy(eng.dir, 4)
        run_dir = ev.run_dir(eng.dir, meta["run_id"])
        self.assertEqual(json.loads((run_dir / handoff.FILE).read_text()),
                         handoff.from_audit(json.loads(real), "demo"))
        v = evaluate(eng, 4, meta["run_id"])
        failed = {c.id for c in v.checks if not c.ok}
        self.assertEqual(v.decision(), "NO_GO")  # the real finding, judged as a run's is
        self.assertIn("events.missing", failed)
        self.assertFalse([i for i in failed if i.startswith("handoff.")], failed)  # the record is not refused

    def test_import_legacy_leaves_a_defective_audit_as_it_is_and_the_gate_names_it(self):
        """An old audit without its lists is imported to be judged, not refused at the door:
        no record can come of it, and the gate refuses the audit by name."""
        from hacvsp import handoff
        eng = Engagement(self.root / "legacy-defective")
        eng.write(f"artifacts/{handoff.AUDIT}", {"summary": {"contracts": 0}})  # no lists
        with mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                mock.patch.object(ev, "target_state", return_value={"commit": COMMIT, "clean": True}):
            meta = ev.import_legacy(eng.dir, 4)
        self.assertFalse((ev.run_dir(eng.dir, meta["run_id"]) / handoff.FILE).exists())
        v = evaluate(eng, 4, meta["run_id"])
        self.assertEqual(v.decision(), "NO_GO")
        failed = {c.id for c in v.checks if not c.ok}
        self.assertIn("audit.missing_events", failed)  # the audit is refused for what it is, first

    def test_import_legacy_catches_defects_with_no_go(self):
        eng = Engagement(self.root / "legacy-bad")
        eng.write("artifacts/EVENT_EMISSION_AUDIT.json", {"summary": {"contracts": 0}})
        with mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                mock.patch.object(ev, "target_state", return_value={"commit": COMMIT, "clean": True}):
            meta = ev.import_legacy(eng.dir, 4)
        v = evaluate(eng, 4, meta["run_id"])
        self.assertEqual(v.decision(), "NO_GO")


class AllRunnersContract(support.FixtureCase):
    def test_every_stage_runner_parses_sources_lib_and_has_no_legacy_signing_escapes(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(LIB_SH)], capture_output=True).returncode, 0)
        for n in range(1, 15):
            runner = next((ROOT / "stages").glob(f"{n:02d}-*/run.sh"))
            with self.subTest(stage=n, runner=runner.name):
                check = subprocess.run(["bash", "-n", str(runner)], capture_output=True, text=True)
                self.assertEqual(check.returncode, 0, check.stderr)
                src = runner.read_text()
                self.assertIn("_lib.sh", src)
                self.assertIn(f"hacvsp_init {n:02d}", src)
                for forbidden in ("ssh-keygen", "cosign", "HACVSP_ALLOW_STRUCTURAL_SIGNOFF",
                                  "HACVSP_ALLOW_UNSIGNED"):
                    self.assertNotIn(forbidden, src, f"{runner} still contains {forbidden}")

    def test_the_runners_use_the_shared_helpers_the_first_run_found_missing(self):
        """2026-12-14: Stage 7 took a README-only directory for a suite, Stage 9 handed
        gambit a remapping to a library that was not there, and Stage 2 read a source
        path out of an artifact file name that has none."""
        stage07 = (ROOT / "stages" / "07-unit-diff-fork" / "run.sh").read_text()
        self.assertIn("suite_has_tests test/differential", stage07)
        self.assertIn("suite_has_tests test/fork", stage07)
        self.assertNotIn("compgen -G", stage07)
        stage09 = (ROOT / "stages" / "09-mutation" / "run.sh").read_text()
        self.assertIn('remappings_for "$WORK/remappings.txt"', stage09)
        self.assertNotIn("--solc_remappings \"$rm\"", stage09)
        stage02 = (ROOT / "stages" / "02-deterministic-build" / "run.sh").read_text()
        self.assertIn("/measure_build.py", stage02)
        self.assertNotIn("on_chain", stage02, "the runner script must not decide what is on-chain")

    def test_every_runner_of_stages_1_to_12_runs_in_the_copy(self):
        """The checkout is mounted read-only. The first end-to-end run, 2026-12-14,
        found every stage that builds writing out/ and cache/ into it, Stage 5
        registering a worktree in its .git, and Stage 9 leaving a mutant applied."""
        allowed = {
            'run_tool git-submodule env GIT_OPTIONAL_LOCKS=0 git -C "$TARGET" submodule status \\',
            '_ "$TARGET" "$BASELINE_COMMIT" "$BASELINE" \\',
        }
        for n in range(1, 13):
            runner = next((ROOT / "stages").glob(f"{n:02d}-*/run.sh"))
            with self.subTest(stage=n):
                src = runner.read_text()
                self.assertIn(f"hacvsp_init {n:02d} copy", src)
                self.assertIn('cd "$WORK" || fail "work copy missing"', src)
                for line in src.splitlines():
                    if "$TARGET" in line:
                        self.assertIn(line.strip(), allowed, f"{runner.name}: {line.strip()}")
                self.assertNotIn("artifacts/mutation-workspace", src)
                self.assertNotIn("rotate_dir", src)
                # What a stage keeps beside the copy's own files is not in the copy:
                # the tools compile the copy, and a second tree of sources inside it
                # would be compiled too.
                self.assertNotIn("$WORK/.hacvsp", src)
        stage05 = (ROOT / "stages" / "05-storage-upgrade" / "run.sh").read_text()
        self.assertIn('BASELINE="$SCRATCH/baseline"', stage05)
        self.assertIn('MWORK="$SCRATCH/mutation-workspace"',
                      (ROOT / "stages" / "09-mutation" / "run.sh").read_text())
        for n in (13, 14):
            runner = next((ROOT / "stages").glob(f"{n:02d}-*/run.sh"))
            self.assertIn(f"hacvsp_init {n:02d}\n", runner.read_text())
        self.assertNotIn("rotate_dir", LIB_SH.read_text())
        # Stage 1 asks git which submodules sit under the project directory. A look for
        # .gitmodules there found none in a repository whose project is one directory
        # of it (2026-12-14), and the gate passed a project that depends on one.
        stage01 = (ROOT / "stages" / "01-dependency-hygiene" / "run.sh").read_text()
        self.assertNotIn("[ -f .gitmodules ]", stage01)
        self.assertIn('env GIT_OPTIONAL_LOCKS=0 git -C "$TARGET" submodule status', stage01)

    def test_stage_13_runner_seals_a_real_run_that_stage_13_gate_evaluates(self):
        from test_gates import evaluate_fixture, stage13_eng
        eng = Engagement(self.root / "live-s13")
        eng.write_all(stage13_eng())
        support.settle_trail(eng)
        with mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN):
            meta = ev.start(eng.dir, 13, commit=COMMIT, tree_clean=True, profile="audit", mode="enforce")
        run_id = meta["run_id"]
        rdir = ev.run_dir(eng.dir, run_id)
        runner = ROOT / "stages" / "13-expert-review" / "run.sh"
        env = dict(os.environ, ENGAGEMENT_DIR=str(eng.dir), PIPELINE_ROOT=str(ROOT),
                   HACVSP_RUN_ID=run_id, HACVSP_RUN_DIR=str(rdir))
        res = subprocess.run(["bash", str(runner)], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        ev.finalize(eng.dir, run_id, runner_exit=0, tree_clean_after=True)
        v = evaluate_fixture(eng, 13, run_id)
        self.assertEqual(v.decision(), "GO", v.failures)


if __name__ == "__main__":
    unittest.main()
