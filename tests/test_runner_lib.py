"""Tests for stages/_lib.sh, docker.run_stage run lifecycle, and evidence.import_legacy."""
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import docker, evidence as ev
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

    def test_rotate_dir_renames_to_timestamp_without_nesting_or_deleting(self):
        eng = Engagement(self.root / "rot")
        work = eng.path("work/mutants")
        work.mkdir(parents=True)
        (work / "m1.txt").write_text("first")
        script = f'''
source "{LIB_SH}"
rotate_dir "{work}"
mkdir -p "{work}"
echo second > "{work}/m2.txt"
rotate_dir "{work}"
'''
        res = self._run_bash(eng, script)
        self.assertEqual(res.returncode, 0, res.stderr)
        rotated = sorted(p.name for p in (eng.path("work")).iterdir())
        self.assertEqual(len(rotated), 2)
        self.assertFalse(work.exists())
        self.assertTrue(all(name.startswith("mutants.") for name in rotated), rotated)
        # Neither rotated directory nests the other.
        for name in rotated:
            self.assertFalse((eng.path("work") / name / "mutants").exists())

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


class DockerRunStage(support.FixtureCase):
    def test_foreground_and_detached_pass_run_env_and_record_container_id(self):
        eng = Engagement(self.root / "docker-run")
        with mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN):
            meta_fg = ev.start(eng.dir, 12, commit=COMMIT, tree_clean=True, profile="audit", mode="enforce")
            meta_bg = ev.start(eng.dir, 9, commit=COMMIT, tree_clean=True, profile="audit", mode="enforce",
                               detach=True)

        calls = []

        def fake_run(cmd, env=None, **kwargs):
            calls.append((list(cmd), dict(env or {})))
            return subprocess.CompletedProcess(cmd, 0, "abc123def456\n", "")

        with mock.patch.object(docker.subprocess, "run", side_effect=fake_run):
            rc_fg, cid_fg = docker.run_stage(eng.dir, 12, run_id=meta_fg["run_id"], detach=False)
            rc_bg, cid_bg = docker.run_stage(eng.dir, 9, run_id=meta_bg["run_id"], detach=True)

        self.assertEqual((rc_fg, cid_fg), (0, None))
        self.assertEqual((rc_bg, cid_bg), (0, "abc123def456"))

        fg_cmd, fg_env = calls[0]
        self.assertIn("--rm", fg_cmd)
        self.assertEqual(fg_env["HACVSP_RUN_ID"], meta_fg["run_id"])
        self.assertEqual(fg_env["HACVSP_RUN_DIR"], f"/engagement/artifacts/runs/{meta_fg['run_id']}")
        self.assertEqual(fg_env["KPROFILE_TELEMETRY_DISABLED"], "true")

        bg_cmd, bg_env = calls[1]
        self.assertNotIn("--rm", bg_cmd)
        self.assertIn("-d", bg_cmd)
        self.assertEqual(bg_env["HACVSP_RUN_ID"], meta_bg["run_id"])
        updated = ev.load_meta(eng.dir, meta_bg["run_id"])
        self.assertEqual(updated["container_id"], "abc123def456")
        self.assertTrue(updated["container_running"])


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
        self.assertIn('remappings_for "$TARGET/remappings.txt"', stage09)
        self.assertNotIn("--solc_remappings \"$rm\"", stage09)
        stage02 = (ROOT / "stages" / "02-deterministic-build" / "run.sh").read_text()
        self.assertIn("/measure_build.py", stage02)
        self.assertNotIn("on_chain", stage02, "the runner script must not decide what is on-chain")

    def test_stage_13_runner_seals_a_real_run_that_stage_13_gate_evaluates(self):
        from test_gates import evaluate_fixture, stage13_eng
        eng = Engagement(self.root / "live-s13")
        eng.write_all(stage13_eng())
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
