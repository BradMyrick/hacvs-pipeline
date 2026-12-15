"""Stage 4. The old gate trusted two counts in a summary and never compared them
with the finding lists. The runner also filtered the findings itself."""
import copy
import unittest

import support
from support import evaluate
from test_gates import FIXTURES

STAGE = 4
RAW = "EVENT_EMISSION_AUDIT.json"


def finding(kind="missing_events"):
    item = {"contract": "Vault", "source": "src/Vault.sol", "function": "setFee",
            "writes": ["feeBps"]}
    if kind == "indexing_warnings":
        item.pop("writes")
        item["event"] = "FeeSet"
        item["issue"] = "no indexed identity topic"
    return item


class Stage4(support.FixtureCase):
    def audit(self, missing=(), warnings=(), suppressed=(), contracts=1, functions=3,
              say=None, count=True):
        summary = {"contracts": contracts, "functions_checked": functions,
                   "missing_event_failures": (say or {}).get("missing", len(missing)),
                   "indexing_warnings": (say or {}).get("warnings", len(warnings))}
        if not count:
            del summary["functions_checked"]
        return {"summary": summary,
                "missing_events": list(missing), "indexing_warnings": list(warnings),
                "mutation_graph": {"src/Vault.sol::Vault": {}}, "suppressed": list(suppressed)}

    def failed(self, audit) -> set:
        eng, run_id = self.build(STAGE, {RAW: audit})
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.failures)
        return {c.id for c in verdict.checks if not c.ok}

    def test_a_summary_that_does_not_count_the_functions_is_no_go(self):
        """The gate cannot tell whether any function was checked, so it does not pass the
        audit. An audit written before the count had this name reads the same way."""
        self.assertIn("events.functions", self.failed(self.audit(count=False)))
        self.assertIn("events.functions", self.failed(self.audit(functions="3")))
        self.assertIn("events.functions", self.failed(self.audit(functions=-1)))

    def test_a_missing_event_is_no_go(self):
        self.assertIn("events.missing", self.failed(self.audit(missing=[finding()])))

    def test_counts_that_disagree_with_the_lists_are_no_go(self):
        """A summary that says zero over a list of one, and the reverse."""
        self.assertIn("events.counts_agree", self.failed(
            self.audit(missing=[finding()], say={"missing": 0})))
        self.assertIn("events.counts_agree", self.failed(self.audit(say={"warnings": 2})))

    def test_an_unindexed_event_is_no_go(self):
        self.assertIn("events.indexed", self.failed(self.audit(warnings=[finding("indexing_warnings")])))

    def test_an_audit_that_loaded_no_contract_is_no_go(self):
        self.assertIn("events.contracts", self.failed(self.audit(contracts=0)))
        self.assertIn("events.contracts", self.failed(self.audit(contracts=None)))

    def test_no_state_changing_function_is_a_warning_not_a_pass_in_disguise(self):
        eng, run_id = self.build(STAGE, {RAW: self.audit(functions=0)})
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "GO")
        self.assertTrue(any("events.functions" in w for w in verdict.warnings))

    def test_findings_the_runner_already_suppressed_are_no_go(self):
        self.assertIn("audit.raw", self.failed(self.audit(suppressed=[finding()])))

    def test_a_finding_without_its_source_or_function_is_no_go(self):
        item = finding()
        del item["source"]
        self.failed(self.audit(missing=[item]))

    def test_a_suppression_naming_file_and_function_still_needs_a_ratification(self):
        eng, run_id = self.build(STAGE, {RAW: self.audit(missing=[finding()])}, **{
            "governance/suppressions.json": [{
                "tool": "event-audit", "finding_id": "missing-event", "file": "src/Vault.sol",
                "function": "setFee", "line_range": "", "commit": "c" * 40,
                "justification": "view-adjacent edge", "reviewer": "brad"}]})
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertTrue(any(f.startswith("suppressions.ratified") for f in verdict.failures))

    def test_the_good_fixture_has_no_suppressed_findings(self):
        self.assertEqual(FIXTURES[STAGE]["run"][RAW]["suppressed"], [])


if __name__ == "__main__":
    unittest.main()
