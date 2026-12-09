"""Stage 7. The old gate read a coverage summary the runner wrote and noted a
failed unit suite without failing on it (reproduction R4). Results are counted
from forge's own JSON now, and coverage is recomputed from the lcov file."""
import copy
import unittest

import support
from support import evaluate
from test_gates import FIXTURES, forge_text

STAGE = 7
UNIT = "unit-results.ndjson"
LCOV = "coverage.lcov"
SUITES = "suites.json"
DIFFERENTIAL = "differential-results.ndjson"
FORK = "fork-results.ndjson"
REQUIRED = {"fork_tests_required": True, "differential_tests_required": True}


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


if __name__ == "__main__":
    unittest.main()
