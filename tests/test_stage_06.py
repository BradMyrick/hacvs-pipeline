"""Stage 6. The old gate read a summary the runner wrote. Tests are counted from
forge's own results now, and the standards come from the intake. Results files
are real `forge test --json` output (tests/fixtures/forge-1.9.0)."""
import unittest

import support
from support import evaluate
from test_gates import FIXTURES, erc20_results, forge_text

STAGE = 6
RESULTS = "compliance-results.ndjson"
EMPTY = forge_text("results-empty.json")       # a run where nothing matched: exit 0, `{}`
MIXED = forge_text("results-mixed.json")       # Success, a Failure and a Skipped
SKIPPED = forge_text("results-skipped.json")   # Success and a Skipped


class Stage6(support.FixtureCase):
    def verdict(self, results=erc20_results(), extra=None, **applicability):
        files = {} if results is None else {RESULTS: results}
        files.update(extra or {})
        eng, run_id = self.build(STAGE, files, **{
            "engagement.json": support.config(applicability=applicability)})
        return evaluate(eng, STAGE, run_id)

    def failed(self, **kw) -> set:
        verdict = self.verdict(**kw)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.failures)
        return {c.id for c in verdict.checks if not c.ok}

    def test_the_intake_must_declare_the_standards(self):
        self.assertIn("intake.erc_standards", self.failed(results=None))
        self.assertIn("intake.erc_standards_declared", self.failed(results=None, erc_standards=[]))

    def test_none_declared_needs_no_suite_and_says_so(self):
        verdict = self.verdict(results=None, erc_standards=["NONE"])
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["skipped_reason"], "NONE declared at intake")

    def test_a_run_in_which_nothing_matched_is_not_a_suite(self):
        """forge exits 0 and prints an empty object."""
        self.assertIn("compliance.tests", self.failed(results=EMPTY, erc_standards=["ERC20"]))

    def test_a_failing_test_is_no_go_and_is_named(self):
        verdict = self.verdict(MIXED, erc_standards=["ERC20"])
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertTrue(any("FailingTest.test_Fails=Failure" in f for f in verdict.failures),
                        verdict.failures)

    def test_a_skipped_test_is_no_go_and_is_named(self):
        """A skipped test verified nothing, and it leaves the exit code at 0."""
        verdict = self.verdict(SKIPPED, erc_standards=["SkipTest"])
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertTrue(any("SkipTest.test_SkipsOnPurpose=Skipped" in f for f in verdict.failures),
                        verdict.failures)

    def test_a_declared_standard_needs_a_passing_suite(self):
        self.assertIn("compliance.suite:ERC721",
                      self.failed(erc_standards=["ERC20", "ERC721"]))

    def test_how_a_standard_is_written_does_not_matter(self):
        for declared in ("ERC20", "ERC-20", "erc20"):
            with self.subTest(declared=declared):
                self.assertEqual(self.verdict(erc_standards=[declared]).decision(), "GO")

    def test_a_summary_the_runner_wrote_is_not_read(self):
        self.assertIn("compliance.tests", self.failed(
            results=EMPTY, extra={"compliance-summary.json": {"applicable": ["ERC20"], "total": 9,
                                                      "passed": 9, "failed": 0,
                                                      "passed_all": True}},
            erc_standards=["ERC20"]))

    def test_the_good_fixture_passes(self):
        self.assertEqual(len(FIXTURES[STAGE]["run"]), 1)
        self.assertEqual(self.verdict(erc_standards=["ERC20"]).decision(), "GO")


if __name__ == "__main__":
    unittest.main()
