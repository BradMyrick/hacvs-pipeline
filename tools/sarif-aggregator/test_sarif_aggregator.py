import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import sarif_aggregator as sa


def slither_report():
    return {
        "success": True,
        "error": None,
        "results": {"detectors": [
            {"check": "reentrancy-eth", "impact": "High", "confidence": "High",
             "description": "Reentrancy in Vault.withdraw(Vault.sol:120-134)",
             "elements": [{"source_mapping": {"filename_relative": "src/Vault.sol",
                                               "lines": [120, 121, 134]}}]},
            {"check": "solc-version", "impact": "Informational", "confidence": "High",
             "description": "Version pragma",
             "elements": [{"source_mapping": {"filename_relative": "src/Vault.sol",
                                               "lines": [2]}}]},
        ]}
    }


def sarif_report():
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Sample", "rules": []}},
            "results": [
                {"ruleId": "centralization-risk", "level": "warning",
                 "message": {"text": "owner can rug"},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "src/Ownable.sol"},
                     "region": {"startLine": 10, "endLine": 12}}}]}]}]}


SUPPRESSIONS = [
    {"tool": "sample", "finding_id": "centralization-risk", "file": "src/Ownable.sol",
     "line_range": "10-12", "git_commit_hash": "a" * 40,
     "justification": "timelock added", "reviewer": "pse",
     "reviewer_signature": "MEUCIQD" + "x" * 40},
]


class TestAggregator(unittest.TestCase):
    def test_severity_mapping(self):
        self.assertEqual(sa.SLITHER_IMPACT["Multi"], "high")
        self.assertEqual(sa.SARIF_LEVEL["error"], "high")

    def test_full_flow(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            sj = td / "slither.json"; sj.write_text(json.dumps(slither_report()))
            sr = td / "sample-report.sarif"; sr.write_text(json.dumps(sarif_report()))
            sp = td / ".security-suppressions.json"; sp.write_text(json.dumps(SUPPRESSIONS))
            out = td / "summary.json"
            rc = sa.main(["--slither-json", str(sj), "--sarif", str(sr),
                          "--suppressions", str(sp), "--out", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text())
            self.assertEqual(data["totals"]["unsuppressed"]["high"], 1)  # reentrancy
            self.assertEqual(data["totals"]["suppressed"], 1)            # sample finding
            self.assertEqual(data["totals"]["unsuppressed"]["info"], 1)  # solc-version

    def test_invalid_suppression_fails_closed(self):
        bad = [dict(SUPPRESSIONS[0], reviewer_signature="short")]
        valid, invalid = sa.validate_suppressions(bad)
        self.assertEqual(valid, [])
        self.assertTrue(any("reviewer_signature" in i for i in invalid))

    def test_line_overlap(self):
        self.assertTrue(sa.lines_overlap("120-134", "125-130"))
        self.assertFalse(sa.lines_overlap("1-10", "11-20"))
        self.assertTrue(sa.lines_overlap("", "5-6"))


FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "solhint-6.2.5"


class SolhintReport(unittest.TestCase):
    """Real output of solhint 6.2.5. See tests/fixtures/solhint-6.2.5/README.md."""

    def refused(self, report: Path) -> str:
        with self.assertRaises(ValueError) as caught:
            sa.parse_solhint(report)
        return str(caught.exception)

    def test_findings_are_counted_from_the_list_and_never_from_the_exit_code(self):
        """solhint exited 0 for this run, with 30 warnings on board."""
        findings = sa.parse_solhint(FIXTURES / "recommended.json")
        self.assertEqual(len(findings), 30)
        first = findings[0]
        self.assertEqual((first["engine"], first["check"], first["file"], first["lines"]),
                         ("solhint", "use-natspec", "src/LintProbe.sol", "6-6"))
        self.assertTrue({"avoid-tx-origin", "check-send-result"} <= {f["check"] for f in findings})
        self.assertEqual({f["severity"] for f in findings}, {"medium"})

    def test_the_pipeline_rule_set_raises_its_findings_to_high(self):
        findings = sa.parse_solhint(FIXTURES / "pipeline" / "lint-probe.json")
        self.assertEqual(sorted((f["check"], f["severity"], f["lines"]) for f in findings),
                         [("avoid-tx-origin", "high", "24-24"),
                          ("check-send-result", "high", "20-20")])

    def test_a_clean_run_is_an_empty_list(self):
        for clean in ("clean.json", "pipeline/scaffold-shape.json"):
            with self.subTest(capture=clean):
                self.assertEqual(sa.parse_solhint(FIXTURES / clean), [])

    def test_an_error_is_high_and_a_warning_is_medium(self):
        """The same probe as `recommended.json`, with one rule raised to error."""
        findings = sa.parse_solhint(FIXTURES / "tx-origin-as-error.json")
        self.assertEqual(len(findings), 30)
        self.assertEqual({f["check"] for f in findings if f["severity"] == "high"},
                         {"avoid-tx-origin"})
        self.assertEqual(sum(f["severity"] == "medium" for f in findings), 29)

    def test_the_sarif_form_names_files_by_machine_path(self):
        """Why the pipeline seals the JSON form and not this one: two machines
        would not produce the same file."""
        sarif = json.loads((FIXTURES / "recommended.sarif").read_text())
        run = sarif["runs"][0]
        self.assertEqual((sarif["version"], run["tool"]["driver"]["name"],
                          run["tool"]["driver"]["version"]), ("2.1.0", "solhint", "6.2.5"))
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                for r in run["results"]}
        self.assertEqual(uris, {"file://<project>/src/LintProbe.sol"})

    def test_a_run_with_no_file_to_lint_says_so_and_writes_no_report(self):
        self.assertIn("No files to lint!", (FIXTURES / "no-files.txt").read_text())
        self.assertEqual(len(list(FIXTURES.glob("*no-files*.json"))), 0)

    def test_a_file_that_does_not_parse_is_a_finding_and_not_a_clean_run(self):
        """This finding has no ruleId, which is how the summary is told apart, so
        it used to be taken for the summary and lost. None of the rules ran on
        that file."""
        alone = sa.parse_solhint(FIXTURES / "parse-error.json")
        self.assertEqual([(f["check"], f["severity"], f["file"], f["lines"]) for f in alone],
                         [("parse-error", "high", "src/Broken.sol", "2-2")])
        self.assertTrue(alone[0]["description"].startswith("Parse error"))
        # The other files are still linted, and solhint's own summary counts both.
        beside = sa.parse_solhint(FIXTURES / "pipeline" / "parse-error-beside-others.json")
        self.assertEqual([(f["check"], f["file"]) for f in beside],
                         [("compiler-version", "src/OldPragma.sol"),
                          ("parse-error", "src/Broken.sol")])

    def test_a_missing_empty_or_lying_report_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td) / "empty.json"
            empty.write_text("")
            for broken in (empty, Path(td) / "gone.json"):
                with self.subTest(report=broken.name):
                    self.assertIn("solhint wrote no report", self.refused(broken))
            data = json.loads((FIXTURES / "recommended.json").read_text())
            data[-1]["conclusion"] = "29 problem/s (29 warning/s)"
            lying = Path(td) / "lying.json"
            lying.write_text(json.dumps(data))
            self.assertIn("says '29 problem/s (29 warning/s)' for 30 finding(s)", self.refused(lying))

    def test_anything_solhint_does_not_write_is_refused(self):
        """One finding and one summary, each taken from a real capture, then each
        pulled out of shape one way at a time."""
        finding = {"line": 20, "column": 9, "severity": "Error",
                   "message": "Check result of \"send\" call", "ruleId": "check-send-result",
                   "fix": None, "filePath": "src/LintProbe.sol"}
        summary = {"conclusion": "1 problem/s (1 error/s)"}
        without = lambda key: [{k: v for k, v in finding.items() if k != key}, summary]  # noqa: E731
        cases = {
            "a list that is not JSON": "{not json",
            "an object, not a list": {"ruleId": "x"},
            "an entry that is not an object": [1],
            "an entry that is neither a finding nor the summary": [finding, {"note": "x"}],
            "a summary with no finding before it": [summary],
            "a summary that counts something else": [finding, {"conclusion": "2 problem/s (2 error/s)"}],
            "two summaries": [finding, summary, summary],
            "a finding after the summary": [finding, summary, finding],
            "a severity solhint does not report": [dict(finding, severity="Info"), summary],
            "a finding without a line": without("line"),
            "a finding without a file": without("filePath"),
            "a rule that is named nothing": [dict(finding, ruleId=""), summary],
            "a parse error without a line": [{"line": None, "column": 0, "severity": "Error",
                                              "message": "Parse error", "filePath": "src/A.sol"}],
        }
        with tempfile.TemporaryDirectory() as td:
            for label, content in cases.items():
                with self.subTest(report=label):
                    report = Path(td) / "report.json"
                    report.write_text(content if isinstance(content, str) else json.dumps(content))
                    self.assertIn("report.json", self.refused(report))

    def test_main_counts_solhint_as_an_engine(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "summary.json"
            sa.main(["--solhint-json", str(FIXTURES / "pipeline" / "lint-probe.json"),
                     "--out", str(out)])
            data = json.loads(out.read_text())
        self.assertEqual(data["engines"]["solhint"], {"report_present": True, "findings": 2})
        self.assertEqual(data["totals"]["unsuppressed"]["high"], 2)

    def test_main_refuses_a_report_and_writes_no_summary(self):
        """A refused report leaves nothing for a gate to read."""
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "summary.json"
            report = Path(td) / "solhint-report.json"
            report.write_text("[] []")
            said = io.StringIO()
            with contextlib.redirect_stderr(said):
                code = sa.main(["--solhint-json", str(report), "--out", str(out)])
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())
        self.assertIn("solhint report refused", said.getvalue())


SLITHER_FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "slither-0.11.6"


class SlitherReport(unittest.TestCase):
    """Real output of slither 0.11.6. See tests/fixtures/slither-0.11.6/README.md."""

    def refused(self, text: str, name: str = "slither-report.json") -> str:
        with self.assertRaises(ValueError) as caught:
            sa.parse_slither_text(text, name)
        return str(caught.exception)

    def test_clean_run_has_empty_results_dict_and_no_findings(self):
        self.assertEqual(sa.parse_slither(SLITHER_FIXTURES / "clean.json"), [])

    def test_findings_capture_preserves_checks_impacts_files_lines_and_functions(self):
        findings = sa.parse_slither(SLITHER_FIXTURES / "findings.json")
        self.assertEqual(len(findings), 7)
        summary = [(f["check"], f["severity"], f["file"], f["lines"], f["function"])
                   for f in findings]
        self.assertEqual(summary[0], ("arbitrary-send-eth", "high", "src/Flawed.sol", "24-28", "sweep"))
        self.assertEqual(summary[1], ("reentrancy-eth", "high", "src/Flawed.sol", "16-22", "withdraw"))
        self.assertEqual(summary[2], ("tx-origin", "medium", "src/Flawed.sol", "24-28", "sweep"))
        self.assertEqual(summary[3], ("missing-zero-check", "low", "src/Flawed.sol", "24-24", "sweep"))
        self.assertEqual(summary[6], ("immutable-states", "info", "src/Flawed.sol", "6-6", ""))

    def test_inline_disable_and_show_ignored_findings_captures_differ_by_tx_origin(self):
        hidden = {f["check"] for f in sa.parse_slither(SLITHER_FIXTURES / "inline-disable-default.json")}
        shown = {f["check"] for f in sa.parse_slither(SLITHER_FIXTURES / "inline-disable-shown.json")}
        self.assertNotIn("tx-origin", hidden)
        self.assertIn("tx-origin", shown)

    def test_failed_missing_or_malformed_slither_report_is_refused(self):
        base_det = {"check": "tx-origin", "impact": "Medium", "confidence": "Medium",
                    "description": "tx.origin", "elements": [
                        {"type": "function", "name": "f",
                         "source_mapping": {"filename_relative": "src/A.sol", "lines": [10]}}]}
        good = lambda dets: json.dumps({"success": True, "error": None, "results": {"detectors": dets}})
        cases = {
            "empty text": "",
            "invalid json": "{not json",
            "not an object": "[]",
            "missing success": json.dumps({"error": None, "results": {}}),
            "success false": json.dumps({"success": False, "error": "solc failed", "results": {}}),
            "non-null error": json.dumps({"success": True, "error": "boom", "results": {}}),
            "missing results": json.dumps({"success": True, "error": None}),
            "detectors not a list": json.dumps({"success": True, "error": None, "results": {"detectors": {}}}),
            "detector not an object": good(["bad"]),
            "detector without check": good([{**base_det, "check": ""}]),
            "unrecognized impact": good([{**base_det, "impact": "Severe"}]),
            "missing impact": good([{k: v for k, v in base_det.items() if k != "impact"}]),
            "elements not a list": good([{**base_det, "elements": None}]),
            "element not an object": good([{**base_det, "elements": ["x"]}]),
            "invalid lines": good([{**base_det, "elements": [
                {"source_mapping": {"filename_relative": "src/A.sol", "lines": [0]}}]}]),
        }
        for label, content in cases.items():
            with self.subTest(case=label):
                self.assertIn("slither-report.json", self.refused(content))

    def test_main_refuses_malformed_slither_and_writes_no_summary(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "summary.json"
            report = Path(td) / "slither-report.json"
            report.write_text(json.dumps({"success": False, "error": "compile failed", "results": {}}))
            said = io.StringIO()
            with contextlib.redirect_stderr(said):
                code = sa.main(["--slither-json", str(report), "--out", str(out)])
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())
        self.assertIn("slither report refused", said.getvalue())


if __name__ == "__main__":
    unittest.main()
