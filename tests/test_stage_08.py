"""Stage 8. The old gate passed with no test results at all (reproduction R5),
and its matrix called a function public when its only guard was
`require(msg.sender == owner)`. Results are counted from forge's own JSON, every
state-changing row needs a test of its own name, and the matrix comes from the
tool tested against the real AST."""
import copy
import shutil
import tempfile
import unittest
from pathlib import Path

import support
from hacvsp import pipetools
from support import ROOT, evaluate
from test_gates import FIXTURES, forge_results, forge_text, matrix_row

STAGE = 8
MATRIX = "ACCESS_CONTROL_MATRIX.json"
RESULTS = "access-control-results.ndjson"
EMPTY = forge_text("results-empty.json")


def matrix(*rows):
    return {"rows": list(rows), "summary": {"entry_points": len(rows)}}


class Stage8(support.FixtureCase):
    def files(self, rows=None, results=EMPTY, **replace):
        files = copy.deepcopy(FIXTURES[STAGE]["run"])
        if rows is not None:
            files[MATRIX] = matrix(*rows)
        files[RESULTS] = results
        files.update(replace)
        return files

    def failed(self, files) -> set:
        eng, run_id = self.build(STAGE, files)
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.failures)
        return {c.id for c in verdict.checks if not c.ok}

    def verdict(self, files):
        eng, run_id = self.build(STAGE, files)
        return evaluate(eng, STAGE, run_id)

    def test_no_results_file_is_no_go(self):
        files = self.files()
        del files[RESULTS]
        self.assertIn(f"artifact:{RESULTS}", self.failed(files))

    def test_a_run_in_which_nothing_matched_is_not_a_suite(self):
        self.assertIn("access.tests", self.failed(self.files()))

    def test_a_failing_access_test_is_no_go(self):
        results = forge_results(passing=["test_matrix_Vault_peek"],
                                failing=["test_matrix_Vault_setFee"])
        self.assertIn("access.tests", self.failed(self.files(results=results)))

    def test_a_skipped_access_test_is_no_go(self):
        results = forge_results(skipped=["test_matrix_Vault_setFee"])
        self.assertIn("access.tests", self.failed(self.files(results=results)))

    def test_every_state_changing_row_needs_a_test_of_its_own_name(self):
        rows = [matrix_row("setFee", ["OWNER"]), matrix_row("setCap", ["OWNER"])]
        results = forge_results(passing=["test_matrix_Vault_setFee", "test_matrix_Vault_other"])
        self.assertIn("matrix.enforced", self.failed(self.files(rows, results)))

    def test_the_old_manual_naming_does_not_count(self):
        """The scaffold README told people to name a manual test matrix_<C>_<f>.
        forge does not run a function whose name does not start with test."""
        results = forge_results(passing=["matrix_Vault_setFee"])
        self.assertIn("matrix.enforced", self.failed(self.files(results=results)))

    def test_a_view_row_needs_no_test(self):
        rows = [matrix_row("setFee", ["OWNER"]), matrix_row("peek", ["PUBLIC"], state_changing=False)]
        self.assertEqual(self.verdict(self.files(rows, forge_results(passing=["test_matrix_Vault_setFee"]))).decision(), "GO")

    def test_an_empty_matrix_is_no_go(self):
        self.assertIn("matrix.nonempty", self.failed(self.files([])))

    def test_a_malformed_row_is_no_go(self):
        broken = matrix_row("setFee", ["OWNER"])
        del broken["allowed_roles"]
        eng, run_id = self.build(STAGE, self.files([broken]))
        verdict = evaluate(eng, STAGE, run_id)
        self.assertIn("matrix.rows_well_formed", {c.id for c in verdict.checks if not c.ok})
        # the message says which row, and what it misses
        self.assertTrue(any("row[0] Vault.setFee misses allowed_roles" in f for f in verdict.failures),
                        verdict.failures)

    def test_authorizing_by_tx_origin_is_a_finding(self):
        rows = [matrix_row("setFee", ["OWNER"]), matrix_row("sweep", ["OWNER"], uses_tx_origin=True)]
        results = forge_results(passing=["test_matrix_Vault_setFee", "test_matrix_Vault_sweep"])
        self.assertIn("access.no_tx_origin", self.failed(self.files(rows, results)))

    def test_public_state_changing_rows_are_reported_for_ratification(self):
        rows = [matrix_row("setFee", ["OWNER"]), matrix_row("donate", ["PUBLIC"])]
        results = forge_results(passing=["test_matrix_Vault_setFee", "test_matrix_Vault_donate"])
        verdict = self.verdict(self.files(rows, results))
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["public_state_changing_rows"], 1)
        self.assertEqual(verdict.details["public_rows_for_ratification"], ["Vault.donate(uint256)"])

    def test_the_real_matrix_and_the_harness_names_agree_end_to_end(self):
        """The tool on the real build-info, then a harness with a test for every
        state-changing row, named the way the tool names them."""
        tool = pipetools.load("access-matrix")
        with tempfile.TemporaryDirectory(dir="/tmp/opencode/hacvsp-test-tmp") as td:
            shutil.copy(ROOT / "tests" / "fixtures" / "forge-1.9.0" / "build-info.json",
                        Path(td) / "bi.json")
            rows = tool.extract(Path(td))
        harness = "test/access-control/AccessMatrix.t.sol"

        def verdict_for(rows, passing):
            files = self.files()
            files[MATRIX] = {"rows": rows, "summary": {"entry_points": len(rows)}}
            files[RESULTS] = forge_results(passing=passing, contract="AccessMatrix", file=harness)
            return self.verdict(files)

        # The fixture authorizes one function by tx.origin on purpose. That is a
        # finding, so the row stays out of the passing case and is tested below.
        origin = [r for r in rows if r["uses_tx_origin"]]
        self.assertEqual([r["function"] for r in origin], ["originGuarded"])
        clean = [r for r in rows if not r["uses_tx_origin"]]
        names = [tool.row_test_name(r["contract"], r["function"])
                 for r in clean if r["state_changing"]]

        verdict = verdict_for(clean, names)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["public_state_changing_rows"], 2)
        self.assertEqual(verdict.details["public_rows_for_ratification"],
                         ["Counter.increment()", "Counter.open(address)"])

        # No guard was missed: the rows the tool calls public have no guard at all.
        self.assertEqual(sorted(r["function"] for r in clean
                                if r["allowed_roles"] == ["PUBLIC"] and r["state_changing"]),
                         ["increment", "open"])

        # One harness test short, and its row is named.
        verdict = verdict_for(clean, names[:-1])
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertTrue(any("Counter.open" in f for f in verdict.failures), verdict.failures)

        # With the tx.origin row in, every test passing does not rescue it.
        every = [tool.row_test_name(r["contract"], r["function"]) for r in rows if r["state_changing"]]
        verdict = verdict_for(rows, every)
        self.assertIn("access.no_tx_origin", {c.id for c in verdict.checks if not c.ok})

if __name__ == "__main__":
    unittest.main()
