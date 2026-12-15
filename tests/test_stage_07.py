"""Stage 7. The old gate read a coverage summary the runner wrote and noted a
failed unit suite without failing on it (reproduction R4). Results are counted
from forge's own JSON now, and coverage is recomputed from the lcov file."""
import contextlib
import copy
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

import support
from hacvsp import evidence as ev, forge
from support import evaluate
from test_gates import FIXTURES, forge_text

STAGE = 7
UNIT = "unit-results.ndjson"
LCOV = "coverage.lcov"
SUITES = "suites.json"
DIFFERENTIAL = "differential-results.ndjson"
FORK = "fork-results.ndjson"
REQUIRED = {"fork_tests_required": True, "differential_tests_required": True}
ROOT = Path(__file__).resolve().parents[1]


def fuzz_name(fixture: str) -> str:
    return forge.parse_results_full(forge_text(fixture), "x")[0]["test"]


_stage = importlib.util.spec_from_file_location(
    "summarize", ROOT / "stages" / "07-unit-diff-fork" / "summarize.py")
summarize = importlib.util.module_from_spec(_stage)
_stage.loader.exec_module(summarize)


def lcov(path="src/Counter.sol", branches=True, prefix=""):
    """An lcov report in the format forge writes (see the real fixture)."""
    lines = [f"TN:", f"SF:{prefix}{path}", "DA:5,1", "DA:6,1", "FN:5,f", "FNDA:1,f"]
    if branches:
        lines += ["BRDA:5,0,0,1", "BRDA:5,0,1,1"]
    lines += ["FNF:1", "FNH:1", "LF:2", "LH:2"]
    if branches:
        lines += ["BRF:2", "BRH:2"]
    return "\n".join(lines + ["end_of_record"]) + "\n"


class Stage7(support.FixtureCase):
    def files(self, **replace):
        files = copy.deepcopy(FIXTURES[STAGE]["run"])
        files.update(replace)
        return files

    def verdict(self, files=None, **applicability):
        base = dict(FIXTURES[STAGE]["eng"]["engagement.json"]["applicability"])
        base.update(applicability)
        eng, run_id = self.build(STAGE, self.files() if files is None else files, **{
            "engagement.json": support.config(applicability=base)})
        return evaluate(eng, STAGE, run_id)

    def failed(self, files=None, **applicability) -> set:
        verdict = self.verdict(files, **applicability)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.failures)
        return {c.id for c in verdict.checks if not c.ok}

    def test_a_failed_unit_test_is_no_go_and_is_named(self):
        verdict = self.verdict(self.files(**{UNIT: forge_text("results-mixed.json")}))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertTrue(any("FailingTest.test_Fails=Failure" in f for f in verdict.failures),
                        verdict.failures)

    def test_a_skipped_unit_test_is_no_go(self):
        self.assertIn("unit.tests", self.failed(self.files(**{UNIT: forge_text("results-skipped.json")})))

    def test_a_run_in_which_nothing_matched_is_not_a_suite(self):
        self.assertIn("unit.tests", self.failed(self.files(**{UNIT: forge_text("results-empty.json")})))

    def test_the_intake_must_say_which_suites_are_required(self):
        self.assertIn("intake.fork_tests_required", self.failed(fork_tests_required=None))
        self.assertIn("intake.differential_tests_required",
                      self.failed(differential_tests_required=None))

    def test_a_required_suite_that_produced_nothing_is_no_go(self):
        self.assertIn("differential.tests", self.failed(differential_tests_required=True))
        self.assertIn("fork.tests", self.failed(fork_tests_required=True))

    def test_a_present_suite_that_was_not_run_is_no_go_whatever_the_intake_says(self):
        """The intake says whether a suite must exist. A suite that exists and
        was not run is missing evidence either way."""
        suites = {"unit": True, "differential": True, "fork": True}
        self.assertEqual(self.failed(self.files(**{SUITES: suites})),
                         {"differential.tests", "fork.tests"})
        self.assertIn("differential.tests", self.failed(self.files(**{SUITES: suites}),
                                                        fork_tests_required=True))
        verdict = self.verdict(self.files(**{SUITES: suites}))
        self.assertTrue(any("HACVSP_FORK_RPC" in f for f in verdict.failures), verdict.failures)

    def test_a_suite_that_does_not_exist_and_is_not_required_is_fine(self):
        suites = {"unit": True, "differential": False, "fork": False}
        self.assertEqual(self.verdict(self.files(**{SUITES: suites})).decision(), "GO")

    def test_a_differential_failure_cannot_be_opted_out(self):
        from test_gates import forge_results
        bad = forge_results(failing=["test_diff_math"], contract="DiffTest", file="test/differential/Diff.t.sol")
        self.assertIn("differential.tests", self.failed(self.files(**{DIFFERENTIAL: bad})))

    def test_a_fork_failure_is_no_go(self):
        from test_gates import forge_results
        bad = forge_results(failing=["test_fork_oracle"], contract="ForkTest", file="test/fork/Fork.t.sol")
        self.assertIn("fork.tests", self.failed(self.files(**{FORK: bad}), fork_tests_required=True))

    def test_suites_json_must_say_whether_each_suite_exists(self):
        verdict = self.verdict(self.files(**{SUITES: {"unit": True}}))
        self.assertIn("suites.fork", {c.id for c in verdict.checks if not c.ok})
        self.assertTrue(any("whether fork tests exist" in f for f in verdict.failures), verdict.failures)
        self.assertIn("suites.unit", self.failed(self.files(**{SUITES: {"differential": False, "fork": False}})))

    def test_coverage_is_recomputed_from_the_lcov(self):
        """The real lcov: 12 of 34 lines, 1 of 11 branches. The runner's summary
        beside it says 100 percent, and is not read."""
        self.assertEqual(FIXTURES[STAGE]["run"]["coverage-summary.json"]["line_pct"], 1.0)
        verdict = self.verdict(self.files(**{LCOV: forge_text("coverage.lcov")}))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertEqual(verdict.details["coverage"],
                         {"line_pct": 35.29, "branch_pct": 9.09, "branch_found": 11, "files": 1})
        self.assertTrue(any("line 35.29%, branch 9.09%" in f for f in verdict.failures),
                        verdict.failures)

    def test_a_record_outside_the_protocol_source_does_not_count(self):
        self.assertIn("coverage.recomputed", self.failed(self.files(**{LCOV: lcov("test/Vault.t.sol")})))
        self.assertIn("coverage.recomputed", self.failed(self.files(**{LCOV: lcov("src/mocks/M.sol")})))
        self.assertIn("coverage.recomputed", self.failed(
            self.files(**{LCOV: lcov()}), source_dirs=["contracts"]))
        self.assertEqual(self.verdict(self.files(**{LCOV: lcov("contracts/V.sol", prefix="../")})).decision(),
                         "NO_GO")

    def test_a_source_directory_the_intake_names_is_honoured(self):
        verdict = self.verdict(self.files(**{LCOV: lcov("contracts/V.sol")}), source_dirs=["contracts"])
        self.assertEqual(verdict.decision(), "GO", verdict.failures)

    def test_an_lcov_with_no_line_counts_is_no_go(self):
        self.assertIn("coverage.recomputed", self.failed(self.files(**{LCOV: "TN:\nSF:src/V.sol\nend_of_record\n"})))

    def test_no_branch_to_measure_is_vacuous_and_said(self):
        verdict = self.verdict(self.files(**{LCOV: lcov(branches=False)}))
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertTrue(any("coverage.no_branches" in w for w in verdict.warnings))
        # Nothing to measure is reported as nothing, not as a perfect score.
        self.assertIsNone(verdict.details["coverage"]["branch_pct"])

    def test_an_exception_cannot_lower_the_bar_until_its_ratification_can_be_verified(self):
        entry = {"kind": "coverage", "tool": "forge-coverage", "finding_id": "line",
                 "file": "src/Counter.sol", "line_range": "11-26", "commit": "c" * 40,
                 "justification": "revert-path instrumentation artifact", "reviewer": "brad"}
        eng, run_id = self.build(STAGE, self.files(**{LCOV: forge_text("coverage.lcov")}),
                                 **{"engagement.json": support.config(applicability=dict(FIXTURES[7]["eng"]["engagement.json"]["applicability"])),
                                    "governance/EXCEPTIONS.json": [entry]})
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertTrue(any("coverage exceptions" in f or "ratification" in f for f in verdict.failures),
                        verdict.failures)

    def test_an_invalid_exception_entry_is_no_go(self):
        entry = {"kind": "coverage", "tool": "forge-coverage", "finding_id": "line",
                 "file": "src/Counter.sol", "line_range": "11-26", "commit": "c" * 40,
                 "justification": "", "reviewer": ""}
        eng, run_id = self.build(STAGE, self.files(**{LCOV: forge_text("coverage.lcov")}), **{
            "engagement.json": support.config(applicability=dict(FIXTURES[7]["eng"]["engagement.json"]["applicability"])),
            "governance/EXCEPTIONS.json": [entry]})
        self.assertIn("exceptions.valid", {c.id for c in evaluate(eng, STAGE, run_id).checks if not c.ok})

    def test_a_non_boolean_source_dirs_is_no_go(self):
        self.assertIn("intake.source_dirs", self.failed(source_dirs="src"))


class UnitSummary(unittest.TestCase):
    """stages/07-unit-diff-fork/summarize.py: the reviewer's text, written from the
    JSON forge wrote. The owner, 2026-12-14: "Stage 7 still runs the tests twice".
    The unit suite ran a second time, bare and outside run_tool, for a text and gas
    report that no gate read."""

    def text(self, fixture: str) -> str:
        return summarize.summarize(forge_text(fixture))

    def test_the_counts_line_counts_what_the_gate_counts(self):
        self.assertTrue(self.text("results-pass.json").endswith("Ran 4 test(s): 4 passed, 0 failed, 0 skipped\n"))
        self.assertTrue(self.text("results-mixed.json").endswith("Ran 8 test(s): 6 passed, 1 failed, 1 skipped\n"))
        self.assertTrue(self.text("results-skipped.json").endswith("Ran 2 test(s): 1 passed, 0 failed, 1 skipped\n"))
        self.assertTrue(self.text("results-empty.json").endswith("Ran 0 test(s): 0 passed, 0 failed, 0 skipped\n"))

    def test_each_test_is_a_line_with_its_mark_and_what_its_kind_reports(self):
        mixed = self.text("results-mixed.json")
        self.assertEqual((mixed.count("[PASS] "), mixed.count("[FAIL] "), mixed.count("[SKIP] ")), (6, 1, 1))
        first = forge.parse_results_full(forge_text("results-pass.json"), "x")[0]
        self.assertIn(f"  [PASS] {first['test']}  (gas {first['numbers']['gas']})", self.text("results-pass.json"))
        fuzz = forge.parse_results_full(forge_text("results-fuzz.json"), "x")[0]
        self.assertIn(f"  [FAIL] {fuzz['test']}  (fuzz: {fuzz['numbers']['runs']} runs, "
                      f"mean gas {fuzz['numbers']['mean_gas']})", self.text("results-fuzz.json"))

    def test_a_test_with_arguments_keeps_the_name_forge_gives_it(self):
        """forge names it `test_fuzz_double(uint256)`. The reader cut the closing
        parenthesis off every such name until this text printed it, on 2026-12-14."""
        self.assertEqual(fuzz_name("results-fuzz.json"), "test_fuzz_double(uint256)")
        self.assertIn("  [FAIL] test_fuzz_double(uint256)  (fuzz:", self.text("results-fuzz.json"))
        self.assertEqual(sorted(r["test"] for r in forge.parse_results_full(forge_text("results-pass.json"), "x")),
                         ["test_increment", "test_open", "test_setNumberAsOwner", "test_viewy"])

    def test_the_text_says_what_it_is_and_where_it_comes_from(self):
        head = self.text("results-pass.json").splitlines()[:2]
        self.assertEqual(head[0], "Stage 7 unit suite, as forge reported it in unit-results.ndjson.")
        self.assertIn("the gate reads", head[1])

    def test_main_writes_the_file_and_prints_the_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, out = Path(tmp) / "results.ndjson", Path(tmp) / "unit-results.txt"
            source.write_text(forge_text("results-pass.json"))
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                self.assertEqual(summarize.main([str(source), str(out)]), 0)
            self.assertEqual(out.read_text(), self.text("results-pass.json"))
            self.assertEqual(said.getvalue().strip(), "Ran 4 test(s): 4 passed, 0 failed, 0 skipped")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(summarize.main([str(source)]), 2)

    def test_forges_output_that_cannot_be_read_is_an_error(self):
        with self.assertRaises(ev.EvidenceError):
            summarize.summarize("{not json")


class RunnerRunsTheSuiteOnce(unittest.TestCase):
    """forge coverage is the second execution of the tests, under instrumentation:
    forge 1.9.0 has no `forge test --coverage` (captured 2026-12-14: unexpected
    argument). The third one is gone."""

    def setUp(self):
        text = (ROOT / "stages" / "07-unit-diff-fork" / "run.sh").read_text()
        self.commands = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))

    def test_the_unit_suite_is_run_once(self):
        self.assertEqual(self.commands.count("forge test --no-match-path"), 1)
        for gone in ("--gas-report", "-vvv", "|| true"):
            self.assertNotIn(gone, self.commands)

    def test_the_text_is_written_from_the_json_by_a_recorded_call(self):
        self.assertIn('run_tool unit-summary env PYTHONPATH="$PIPELINE/lib" python3 -B', self.commands)
        self.assertIn('"$ART/unit-results.ndjson" "$ART/unit-results.txt"', self.commands)


if __name__ == "__main__":
    unittest.main()
