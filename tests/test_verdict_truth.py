"""A verdict says only what is true of the run it describes.

`failures` prints failing checks only, so a passing check that carried the
text of the failure it did not have was never seen there. It was in the
`checks` array of every GO verdict: "the client checkout was not clean when
the run started", on a check that passed because the checkout was clean.
"""
import unittest

import support
from hacvsp import gatecore
from test_gates import FIXTURES, evaluate_fixture

MIGRATED = sorted(FIXTURES)

# Statements that were printed on passing checks before the collector kept
# failure text for failing checks only. Each is false when its check passes.
FALSE_ON_PASS = (
    "expected a JSON",
    "the client checkout was not clean",
    "the client checkout was changed",
    "the runner container is still running",
    "the run used a different toolchain",
    "image digests not frozen",
    "the failure was not tolerated",
    "the two builds produced different",
    "the runner suppressed",
    "no baseline commit is declared",
    "no passing conformance",
    "empty access matrix",
    "intake must say",
    "no fuzzing engine is declared",
    "no invariant test",
    "declared and not read",
    "forge did not run",
)


def states_a_failure(detail: str) -> bool:
    """Whether a check's text is the text of a failure."""
    return any(phrase in detail for phrase in FALSE_ON_PASS)


class Collector(support.FixtureCase):
    def test_failure_text_is_kept_only_when_the_check_failed(self):
        c = gatecore.Collector(run=None)
        c.add("passed", True, "the thing was wrong")
        c.add("failed", False, "the thing was wrong")
        self.assertEqual([(x.ok, x.detail) for x in c.checks],
                         [(True, ""), (False, "the thing was wrong")])

    def test_what_was_found_can_be_said_of_a_passing_check(self):
        c = gatecore.Collector(run=None)
        c.add("a", True, "no suite ran", passed="no suite exists, and none is required")
        c.add("b", False, "no suite ran", passed="no suite exists, and none is required")
        self.assertEqual([(x.ok, x.detail) for x in c.checks],
                         [(True, "no suite exists, and none is required"), (False, "no suite ran")])

    def test_a_check_function_returns_what_it_found_as_a_third_value(self):
        c = gatecore.Collector(run=None)
        c.check("ok", lambda: (True, "unreviewed: 2", "unreviewed: 0"))
        c.check("bad", lambda: (False, "unreviewed: 2", "unreviewed: 0"))
        self.assertEqual([(x.ok, x.detail) for x in c.checks],
                         [(True, "unreviewed: 0"), (False, "unreviewed: 2")])

    def test_a_check_function_returning_the_wrong_shape_fails_its_check(self):
        c = gatecore.Collector(run=None)
        self.assertFalse(c.check("odd", lambda: (True,)))
        self.assertIn("returned 1 values", c.checks[-1].detail)


class Verdicts(support.FixtureCase):
    def verdict(self, stage, **build):
        fixture = FIXTURES[stage]
        eng, run_id = self.build(stage, fixture["run"], tools=fixture.get("tools"),
                                 params=fixture.get("params"), **fixture.get("eng", {}))
        return evaluate_fixture(eng, stage, run_id)

    def test_no_passing_check_carries_failure_text(self):
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                verdict = self.verdict(stage)
                self.assertEqual(verdict.decision(), "GO", verdict.failures)
                false = [f"{c.id}: {c.detail}" for c in verdict.checks
                         if c.ok and states_a_failure(c.detail)]
                self.assertEqual(false, [])

    def test_the_explanation_of_a_pass_is_kept(self):
        """A check can pass because there was nothing to judge. That reads
        differently from one that passed on evidence, and must say so."""
        stage = 7
        fixture = FIXTURES[stage]
        eng, run_id = self.build(stage, fixture["run"], **fixture["eng"])
        verdict = support.evaluate(eng, stage, run_id)
        read = {c.id: c.detail for c in verdict.checks if c.ok}
        self.assertEqual(read["differential.tests"],
                         "no differential suite, and none is required")
        self.assertEqual(read["unit.tests"], "")

    def test_the_state_of_the_run_is_described_the_same_way_either_way(self):
        """Four checks read the same whether they pass or fail: the run's
        status, its commit, the runner's exit and its profile. They keep that
        text on a pass. The checkout checks have only failure text, so a
        clean checkout says nothing and a dirty one says so."""
        good = {c.id: (c.ok, c.detail) for c in self.verdict(1).checks}
        self.assertEqual(good["run.completed"], (True, "run status is 'completed'"))
        self.assertEqual(good["run.runner_exit"], (True, "runner exit code 0"))
        self.assertEqual(good["run.tree_clean_before"], (True, ""))
        self.assertEqual(good["run.tree_clean_after"], (True, ""))
        eng, run_id = self.build(1, FIXTURES[1]["run"],
                                 run={"outcome": "failed", "tree_clean_after": False})
        bad = {c.id: (c.ok, c.detail) for c in support.evaluate(eng, 1, run_id).checks}
        self.assertEqual(bad["run.completed"], (False, "run status is 'failed'"))
        self.assertEqual(bad["run.tree_clean_after"],
                         (False, "the client checkout was changed by the run, or was not "
                                 "checked after it: git status is not empty after the run"))
        self.assertEqual(bad["run.tree_clean_before"], (True, ""))

    def test_a_tolerated_failure_passes_and_is_still_read(self):
        eng, run_id = self.build(4, FIXTURES[4]["run"],
                                 tools=[{"name": "slither", "exit": 1, "seconds": 1.0,
                                         "tolerated": True, "reason": "out of memory, rerun"}])
        verdict = support.evaluate(eng, 4, run_id)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        tool = next(c for c in verdict.checks if c.id == "tool:slither")
        self.assertTrue(tool.ok)
        self.assertEqual(tool.detail, "slither exited 1, tolerated: out of memory, rerun")

    def test_a_tool_that_exited_0_says_nothing(self):
        eng, run_id = self.build(4, FIXTURES[4]["run"],
                                 tools=[{"name": "slither", "exit": 0, "seconds": 1.0,
                                         "tolerated": False, "reason": ""}])
        tool = next(c for c in support.evaluate(eng, 4, run_id).checks if c.id == "tool:slither")
        self.assertEqual((tool.ok, tool.detail), (True, ""))

    def test_the_fixture_builder_refuses_a_run_option_in_the_wrong_place(self):
        """`outcome="failed"` written as an engagement file builds a healthy
        run. A test that meant a failed one would not be testing failure."""
        with self.assertRaises(TypeError) as caught:
            self.build(1, FIXTURES[1]["run"], outcome="failed")
        self.assertIn("outcome", str(caught.exception))
        self.assertIn("build(run=", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
