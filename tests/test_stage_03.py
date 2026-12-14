"""Stage 3: Solhint rule set against the pinned catalogue, copy helper, and the
Stage 3 gate evaluator over real Slither 0.11.6 and Solhint 6.2.5 captures."""
import hashlib
import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import governance, pipetools, sig, signing, spec
from support import COMMIT, evaluate, failed_ids
from test_gates import (FIXTURES as GATE_FIXTURES, scribble_annotations, slither_finding,
                        slither_report, solhint_directives)
from test_sig import ANVIL, FakeCast, SIGNATURE, registry_file
from test_signing import FORWARD, REAL_CAST

ROOT = Path(__file__).resolve().parents[1]
STAGE = 3
FIXTURES = ROOT / "tests" / "fixtures" / "solhint-6.2.5"
SLITHER = ROOT / "tests" / "fixtures" / "slither-0.11.6"
RULES = ROOT / "stages" / "03-static-analysis" / "solhint.json"
sa = pipetools.load("sarif-aggregator")
COPY_PATH = ROOT / "stages" / "03-static-analysis" / "solhint_copy.py"
_spec = importlib.util.spec_from_file_location("solhint_copy", COPY_PATH)
copy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(copy)
NOTES_PATH = ROOT / "stages" / "03-static-analysis" / "annotations.py"
_spec = importlib.util.spec_from_file_location("annotations", NOTES_PATH)
notes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(notes)


def security_rules() -> dict:
    """The security rules solhint 6.2.5 ships, by name. Read from the package."""
    data = json.loads((FIXTURES / "rules-by-category.json").read_text())
    return {r["rule"]: r for r in data["categories"]["security"]}


def captured(name: str) -> list:
    return sa.parse_solhint(FIXTURES / "pipeline" / name)


class RuleSet(unittest.TestCase):
    def config(self) -> dict:
        return json.loads(RULES.read_text())["rules"]

    def test_the_config_is_the_security_rules_of_the_pinned_solhint_each_an_error(self):
        rules = security_rules()
        self.assertEqual(len(rules), 18)
        self.assertEqual(set(self.config()), set(rules))
        for name, value in self.config().items():
            with self.subTest(rule=name):
                self.assertEqual(value[0] if isinstance(value, list) else value, "error")

    def test_the_catalogue_is_of_the_version_that_is_pinned(self):
        """A new pin needs a new catalogue and new captures."""
        read = json.loads((FIXTURES / "rules-by-category.json").read_text())["solhint"]
        pinned = spec.load_pins()["SOLHINT_VERSION"]
        self.assertEqual(read, pinned)
        self.assertEqual((FIXTURES / "version.txt").read_text().strip(), "solhint " + pinned)
        self.assertEqual(
            spec.load_spec()["toolchain_environment"]["pinned_tool_versions"]["solhint"], pinned)

    def test_the_captures_were_made_with_the_config_as_it_is(self):
        recorded = (FIXTURES / "pipeline" / "config.sha256").read_text().split()[0]
        self.assertEqual(hashlib.sha256(RULES.read_bytes()).hexdigest(), recorded,
                         "the rule set changed after the captures were taken")

    def test_every_rule_fires_under_the_config_and_nothing_else_does(self):
        findings = captured("rule-probe.json")
        self.assertEqual({f["check"] for f in findings}, set(security_rules()))
        self.assertEqual({f["severity"] for f in findings}, {"high"})
        self.assertEqual(len(findings), 26)

    def test_both_rules_that_take_an_option_state_it(self):
        """Each is an error on code the pipeline compiles when left at its default."""
        rules = security_rules()
        self.assertEqual({name for name, r in rules.items() if r["default"]},
                         {"compiler-version", "func-visibility"})
        config = self.config()
        # The rule's own note: required to be true for Solidity >=0.7.0.
        self.assertEqual(config["func-visibility"], ["error", {"ignoreConstructors": True}])
        # Solhint's default floor, written out so that the number can be seen.
        self.assertEqual(config["compiler-version"], ["error", "^0.8.24"])

    def test_a_constructor_is_not_a_finding_and_the_option_is_why(self):
        """With the option at its default every constructor is one. The two
        captures differ in that option and in nothing else."""
        good, default = captured("rule-probe.json"), captured("rule-probe-default-options.json")
        on_constructor = [f for f in default if f["file"] == "src/WithCtor.sol"]
        self.assertEqual([(f["check"], f["lines"]) for f in on_constructor],
                         [("func-visibility", "7-7")])
        self.assertEqual([f for f in good if f["file"] == "src/WithCtor.sol"], [])
        self.assertEqual(len(default) - len(good), 1)
        # ... and the two runs differ in their config by the two options only.
        as_captured = json.loads((FIXTURES / "pipeline" / "rule-probe-default-options.config.json")
                                 .read_text())["rules"]
        self.assertEqual({k for k in as_captured if as_captured[k] != self.config().get(k)},
                         {"compiler-version", "func-visibility"})
        self.assertEqual({as_captured[k] for k in ("compiler-version", "func-visibility")}, {"error"})

    def test_the_compiler_floor_decides_by_the_lowest_version_a_pragma_allows(self):
        findings = [f for f in captured("parse-error-beside-others.json")
                    if f["file"] == "src/OldPragma.sol"]
        self.assertEqual([(f["check"], f["severity"], f["lines"]) for f in findings],
                         [("compiler-version", "high", "2-2")])

    def test_what_the_rules_miss_is_on_record(self):
        """`to.call{value: v}("")` is how current Solidity sends value with a call.
        Its result assigned, and state changed after it: nothing is reported.
        The runbook leans on this, so a new solhint that sees more is noticed."""
        fired = {}
        for f in captured("call-value-forms.json"):
            fired.setdefault(f["lines"], set()).add(f["check"])
        self.assertEqual(fired, {"8-8": {"no-unchecked-calls"},
                                 "22-22": {"avoid-low-level-calls", "avoid-call-value",
                                           "no-unchecked-calls"}})


def _suppression(tool: str, finding_id: str, file: str, line_range: str = "",
                 function: str = "", commit: str = COMMIT) -> dict:
    return {"tool": tool, "finding_id": finding_id, "file": file,
            "line_range": line_range, "function": function, "commit": commit,
            "justification": "reviewed and bounded", "reviewer": "brad"}


class Stage3Evaluator(support.FixtureCase):
    """Run-scoped Stage 3 evaluator over primary Slither and Solhint reports."""

    def base_files(self) -> dict:
        return dict(GATE_FIXTURES[STAGE]["run"])

    def verdict(self, files: dict | None = None, **eng_files):
        eng, run_id = self.build(STAGE, self.base_files() if files is None else files, **eng_files)
        return evaluate(eng, STAGE, run_id)

    def _ratify_with_fake_cast(self, eng: support.Engagement, entries: list[dict]):
        eng.write(governance.SUPPRESSIONS, entries)
        fields = {"engagement": "demo", "repo": "https://example.invalid/demo",
                  "commit": sig.commit32(COMMIT),
                  "suppressionRoot": governance.root_of(entries),
                  "exceptionsRoot": governance.root_of([], "exception")}
        payload = sig.typed_data(sig.RATIFICATION, {**fields, "issuedAt": 1700000000})
        eng.write("signatures/ratifications.eip712.json", payload)
        eng.write("signatures/ratifications.sig", SIGNATURE + "\n")
        return FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")

    def test_clean_real_slither_and_solhint_is_go(self):
        v = self.verdict()
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertEqual(v.details["engines"], {"slither": {"findings": 0}, "solhint": {"findings": 0}})
        self.assertEqual(v.details["totals"]["total"], 0)
        self.assertEqual(v.warnings, [])

    def test_pinned_slither_version_matches_fixture(self):
        self.assertEqual((SLITHER / "version.txt").read_text().strip(),
                         spec.load_pins()["SLITHER_VERSION"])

    def test_the_annotations_record_is_required(self):
        files = self.base_files()
        del files["scribble-annotations.json"]
        verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("artifact:scribble-annotations.json", failed_ids(verdict))

    def test_an_annotations_record_that_is_not_what_the_helper_writes_is_no_go(self):
        one = {"file": "src/Counter.sol", "line": 23, "text": "/// #if_succeeds number != newNumber;"}
        other = dict(one, line=40)
        for label, written, check, why in (
                ("a list, not an object", [], "annotations.shape", "expected a JSON object"),
                ("another directory", dict(scribble_annotations(), source_dir="contracts"),
                 "annotations.recorded", "it reads 'contracts', not 'src'"),
                ("no list of lines", {"source_dir": "src", "annotations": 0, "files": []},
                 "annotations.recorded", "found and files are not lists"),
                ("a count above the list", dict(scribble_annotations([one]), annotations=2),
                 "annotations.count", "annotations says 2, and the list holds 1 line(s)"),
                ("a count below the list", dict(scribble_annotations([one]), annotations=0),
                 "annotations.count", "annotations says 0, and the list holds 1 line(s)"),
                ("a line that is no annotation", scribble_annotations([dict(one, text="function setNumber() {}")]),
                 "annotations.recorded", "is not a line holding #if_succeeds"),
                ("a line outside src/", scribble_annotations([dict(one, file="lib/Dep.sol")]),
                 "annotations.recorded", "is not a line holding #if_succeeds"),
                ("a line with no number", scribble_annotations([dict(one, line="23")]),
                 "annotations.recorded", "is not a line holding #if_succeeds"),
                ("the same line twice", scribble_annotations([one, dict(one)]),
                 "annotations.recorded", "src/Counter.sol:23 is listed twice"),
                ("a file the lines are not in", dict(scribble_annotations([one]), files=["src/Other.sol"]),
                 "annotations.recorded", "files does not name each file the entries are in"),
        ):
            with self.subTest(record=label):
                verdict = self.verdict({**self.base_files(), "scribble-annotations.json": written})
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertIn(check, failed_ids(verdict))
                self.assertIn(why, " | ".join(c.detail for c in verdict.checks if not c.ok))

    def test_annotations_are_kept_and_named_for_the_auditor_and_do_not_fail_the_stage(self):
        """Scribble is retired (D62): an annotation is a property the client wrote that
        nothing in the pipeline ran. The stage passes on its engines' evidence, and the
        verdict says what went unrun."""
        first = {"file": "src/Counter.sol", "line": 23, "text": "/// #if_succeeds number != newNumber;"}
        second = {"file": "src/Counter.sol", "line": 40, "text": "/// #if_succeeds number < 100;"}
        third = {"file": "src/Pool.sol", "line": 9, "text": "/// #if_succeeds true;"}
        verdict = self.verdict({**self.base_files(), "scribble-annotations.json": scribble_annotations([first, second, third])})
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["scribble_annotations"],
                         {"annotations": 3, "files": ["src/Counter.sol", "src/Pool.sol"]})
        self.assertEqual(verdict.warnings, [
            "annotations.unchecked: 3 #if_succeeds annotation(s) in 2 file(s) went unrun: the pipeline "
            "checks properties as test_Proof* tests (src/Counter.sol:23, src/Counter.sol:40, src/Pool.sol:9)"])

    def test_no_annotation_raises_no_warning_and_is_recorded_as_none(self):
        verdict = self.verdict()
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["scribble_annotations"], {"annotations": 0, "files": []})
        self.assertNotIn("annotations.unchecked", {c.id for c in verdict.checks})

    def test_real_slither_findings_capture_is_no_go_and_ignores_lying_summary(self):
        files = self.base_files()
        files["slither-report.json"] = (SLITHER / "findings.json").read_text()
        files["static-analysis-summary.json"] = {
            "totals": {"unsuppressed": {"critical": 0, "high": 0, "medium": 0}},
            "invalid_suppressions": [],
            "engines": {"slither": {"report_present": True, "findings": 0},
                        "solhint": {"report_present": True, "findings": 0}},
        }
        v = self.verdict(files)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("static.unsuppressed", failed_ids(v))
        self.assertEqual(v.details["totals"]["unsuppressed"],
                         {"critical": 0, "high": 2, "medium": 1, "low": 1, "info": 3})

    def test_low_and_informational_slither_findings_alone_pass(self):
        files = self.base_files()
        files["slither-report.json"] = slither_report(
            slither_finding("missing-zero-check", "Low", lines=(10,)),
            slither_finding("low-level-calls", "Informational", lines=(12,)),
            slither_finding("immutable-states", "Optimization", lines=(5,)),
        )
        v = self.verdict(files)
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertEqual(v.details["totals"]["unsuppressed"],
                         {"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 2})

    def test_real_solhint_errors_and_warnings_and_parse_error_block(self):
        cases = [
            ("pipeline/lint-probe.json", ["LintProbe.sol"], "avoid-tx-origin"),
            ("recommended.json", ["LintProbe.sol"], "use-natspec"),
            ("parse-error.json", ["Broken.sol"], "parse-error"),
        ]
        for rel, copied, expected_check in cases:
            with self.subTest(capture=rel):
                files = self.base_files()
                files["solhint-report.json"] = (FIXTURES / rel).read_text()
                files["solhint-directives.json"] = solhint_directives(copied)
                v = self.verdict(files)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn("static.unsuppressed", failed_ids(v))
                self.assertTrue(any(expected_check in f for f in v.failures), v.failures)

    def test_failed_or_malformed_slither_report_is_no_go(self):
        bad_reports = {
            "empty": "",
            "success false": json.dumps({"success": False, "error": "solc failed", "results": {}}),
            "non-null error": json.dumps({"success": True, "error": "err", "results": {}}),
            "missing success": json.dumps({"error": None, "results": {}}),
            "unknown impact": json.dumps({"success": True, "error": None, "results": {"detectors": [
                {"check": "x", "impact": "Severe", "elements": []}]}}),
        }
        for label, raw in bad_reports.items():
            with self.subTest(case=label):
                files = self.base_files()
                files["slither-report.json"] = raw
                v = self.verdict(files)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn("slither.report", failed_ids(v))

    def test_malformed_or_lying_solhint_report_is_no_go(self):
        lying = json.loads((FIXTURES / "pipeline" / "lint-probe.json").read_text())
        lying[-1]["conclusion"] = "1 problem/s (1 error/s)"
        for label, raw in (("empty", ""), ("object", "{}"), ("lying summary", json.dumps(lying))):
            with self.subTest(case=label):
                files = self.base_files()
                files["solhint-report.json"] = raw
                v = self.verdict(files)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn("solhint.report", failed_ids(v))

    def test_solhint_directives_validation_and_file_matching(self):
        base_dir = solhint_directives(["CleanProbe.sol"])
        bad_cases = {
            "zero files copied": {**base_dir, "files_copied": 0, "files": []},
            "empty source_dir": {**base_dir, "source_dir": ""},
            "mismatched files length": {**base_dir, "files_copied": 2},
            "bad sha256": {**base_dir, "files": [{"file": "CleanProbe.sol", "sha256": "xyz",
                                                   "copy_sha256": "0" * 64}]},
            "files_rewritten disagrees with hashes": {**base_dir, "files_rewritten": 1},
            "directive on unlisted file": {
                **base_dir, "files_rewritten": 0,
                "directives": [{"file": "Ghost.sol", "line": 3, "text": "// solhint-disable"}]},
            "rewritten file without directive record": {
                "source_dir": "src", "files_copied": 1, "files_rewritten": 1,
                "files": [{"file": "CleanProbe.sol", "sha256": "0" * 64, "copy_sha256": "1" * 64}],
                "directives": []},
        }
        for label, bad in bad_cases.items():
            with self.subTest(case=label):
                files = self.base_files()
                files["solhint-directives.json"] = bad
                v = self.verdict(files)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn("solhint.directives", failed_ids(v))

        # Solhint finding referencing a file not listed in solhint-directives.json fails.
        files = self.base_files()
        files["solhint-report.json"] = (FIXTURES / "pipeline" / "lint-probe.json").read_text()
        files["solhint-directives.json"] = solhint_directives(["Other.sol"])
        v = self.verdict(files)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("solhint.files_match", failed_ids(v))

    def test_inert_directives_record_is_warning_not_blocker_when_reports_clean(self):
        record = json.loads((FIXTURES / "sources" / "directive-probe" / "record.json").read_text())
        files = self.base_files()
        files["solhint-directives.json"] = record
        v = self.verdict(files)
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertTrue(any("solhint.directives_found" in w for w in v.warnings), v.warnings)
        self.assertEqual(v.details["solhint_directives"]["directives"], 6)

    def test_unratified_suppression_does_not_suppress_blocking_finding(self):
        files = self.base_files()
        files["slither-report.json"] = slither_report(
            slither_finding("tx-origin", "Medium", file="src/Flawed.sol", lines=(24, 28), function="sweep"))
        entry = _suppression("slither", "tx-origin", "src/Flawed.sol", line_range="24-28")
        v = self.verdict(files, **{governance.SUPPRESSIONS: [entry]})
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("suppressions.ratified", failed_ids(v))
        self.assertIn("static.unsuppressed", failed_ids(v))

    def test_ratified_suppressions_cover_only_exact_tool_file_check_and_range(self):
        files = self.base_files()
        files["slither-report.json"] = (SLITHER / "findings.json").read_text()
        files["solhint-report.json"] = (FIXTURES / "pipeline" / "lint-probe.json").read_text()
        files["solhint-directives.json"] = solhint_directives(["LintProbe.sol"])

        # All 5 blocking findings: 2 High + 1 Medium from Slither, 2 High from Solhint.
        all_five = [
            _suppression("slither", "arbitrary-send-eth", "src/Flawed.sol", line_range="24-28"),
            _suppression("slither", "reentrancy-eth", "src/Flawed.sol", function="withdraw"),
            _suppression("slither", "tx-origin", "src/Flawed.sol", line_range="25-26"),
            _suppression("solhint", "check-send-result", "src/LintProbe.sol", line_range="20-20"),
            _suppression("solhint", "avoid-tx-origin", "src/LintProbe.sol", line_range="24-24"),
        ]
        with support.tmpdir() as reg_dir:
            reg = registry_file(reg_dir)
            eng = support.Engagement(self.root / "ratified-ok")
            cast = self._ratify_with_fake_cast(eng, all_five)
            run_id = eng.run(STAGE, files)
            with mock.patch.object(sig, "REVIEWERS", reg), mock.patch.object(sig.subprocess, "run", cast):
                v = evaluate(eng, STAGE, run_id)
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertEqual(v.details["totals"]["suppressed"], 5)
        self.assertEqual(v.details["totals"]["unsuppressed"]["high"], 0)
        self.assertEqual(v.details["totals"]["unsuppressed"]["medium"], 0)

        # Negative cases: substring file, wrong line range, tool="any", dual source.
        mismatches = [
            ("substring file", {**all_five[0], "file": "Flawed.sol"}),
            ("disjoint line range", {**all_five[0], "line_range": "1-5"}),
            ("tool any", {**all_five[0], "tool": "any"}),
            ("wrong commit", {**all_five[0], "commit": "d" * 40}),
        ]
        for label, bad_first in mismatches:
            with self.subTest(case=label), support.tmpdir() as reg_dir:
                reg = registry_file(reg_dir)
                eng = support.Engagement(self.root / f"bad-{label.replace(' ', '-')}")
                entries = [bad_first] + all_five[1:]
                cast = self._ratify_with_fake_cast(eng, entries)
                run_id = eng.run(STAGE, files)
                with mock.patch.object(sig, "REVIEWERS", reg), mock.patch.object(sig.subprocess, "run", cast):
                    v = evaluate(eng, STAGE, run_id)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertIn("static.unsuppressed", failed_ids(v), label)

    def test_dual_suppression_sources_fail_closed_without_suppressing(self):
        files = self.base_files()
        files["slither-report.json"] = slither_report(
            slither_finding("tx-origin", "Medium", file="src/Flawed.sol", lines=(24, 28)))
        entry = _suppression("slither", "tx-origin", "src/Flawed.sol", line_range="24-28")
        v = self.verdict(files, **{governance.SUPPRESSIONS: [entry],
                                   governance.LEGACY_SUPPRESSIONS: [entry]})
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("suppressions.single_source", failed_ids(v))
        self.assertIn("static.unsuppressed", failed_ids(v))
        self.assertNotIn("suppressions.none", [c.id for c in v.checks])

    def test_unlocated_slither_finding_cannot_be_suppressed(self):
        """A Slither detector with empty elements has no file and cannot be suppressed."""
        files = self.base_files()
        files["slither-report.json"] = json.dumps({
            "success": True, "error": None,
            "results": {"detectors": [{"check": "reentrancy-eth", "impact": "High",
                                       "confidence": "High", "description": "x", "elements": []}]},
        })
        entry = _suppression("slither", "reentrancy-eth", "src/Flawed.sol", line_range="1-999")
        with support.tmpdir() as reg_dir:
            reg = registry_file(reg_dir)
            eng = support.Engagement(self.root / "unlocated")
            cast = self._ratify_with_fake_cast(eng, [entry])
            run_id = eng.run(STAGE, files)
            with mock.patch.object(sig, "REVIEWERS", reg), mock.patch.object(sig.subprocess, "run", cast):
                v = evaluate(eng, STAGE, run_id)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("static.unsuppressed", failed_ids(v))


class ScribbleAnnotations(unittest.TestCase):
    """stages/03-static-analysis/annotations.py: the lines under src/ that hold `#if_succeeds`.
    Scribble is retired from Stage 3 (plan D62); the auditor gets this list instead."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_each_line_under_src_that_holds_the_directive_is_listed_by_file_and_line(self):
        self.write("src/Counter.sol", "contract Counter {\n    uint256 public number;\n"
                   "    /// #if_succeeds number != newNumber;\n"
                   "    function setNumber(uint256 newNumber) external { number = newNumber; }\n"
                   '    /// #if_succeeds {:msg "grows"} number > 0;\n    function grow() external {}\n}\n')
        self.write("src/Deep/Pool.sol", "contract Pool {\n    //#if_succeeds true;\n}\n")
        self.write("lib/Dep.sol", "/// #if_succeeds true;\n")
        self.write("test/Counter.t.sol", "/// #if_succeeds true;\n")
        found = notes.annotations(self.root, "src")
        self.assertEqual([(a["file"], a["line"]) for a in found],
                         [("src/Counter.sol", 3), ("src/Counter.sol", 5), ("src/Deep/Pool.sol", 2)])
        self.assertEqual(found[0]["text"], "/// #if_succeeds number != newNumber;")
        written = notes.record(self.root, "src")
        self.assertEqual(written, {
            "source_dir": "src", "annotations": 3,
            "files": ["src/Counter.sol", "src/Deep/Pool.sol"], "found": found})

    def test_a_tree_with_no_annotation_says_so(self):
        self.write("src/Counter.sol", "contract Counter {}\n")
        self.assertEqual(notes.record(self.root, "src"),
                         {"source_dir": "src", "annotations": 0, "files": [], "found": []})
        # And so does one with no src/ at all: the count is of what is there.
        bare = self.root / "bare"
        bare.mkdir()
        self.assertEqual(notes.record(bare, "src"),
                         {"source_dir": "src", "annotations": 0, "files": [], "found": []})

    def test_main_writes_the_record_the_gate_reads(self):
        self.write("src/Counter.sol", "/// #if_succeeds true;\n")
        out = self.root / "out" / "scribble-annotations.json"
        self.assertEqual(notes.main([str(self.root), "src/", str(out)]), 0)
        self.assertEqual(json.loads(out.read_text()), notes.record(self.root, "src"))
        self.assertEqual(notes.main([str(self.root)]), 2)


class ScribbleRetired(unittest.TestCase):
    """Plan D62 (owner, 2026-12-14): Scribble leaves Stage 3 and SPEC's pinned tools. The
    pin stays in docker/pins.env: the tools image is still built with it."""

    def test_spec_names_no_scribble_and_the_pin_map_follows(self):
        pinned = spec.load_spec()["toolchain_environment"]["pinned_tool_versions"]
        self.assertNotIn("scribble", pinned)
        self.assertNotIn("scribble", spec.TOOL_PIN_VARS)
        names = [s["name"] for s in spec.load_spec()["stages"][2]["software"]]
        self.assertEqual(names, ["Slither", "Solhint", "SARIF Aggregator"])

    def test_the_pin_stays_as_the_record_of_what_the_image_holds(self):
        self.assertEqual(spec.load_pins()["SCRIBBLE_VERSION"], "0.7.10")
        dockerfile = (ROOT / "docker" / "hacvsp-tools.Dockerfile").read_text()
        self.assertIn('npm install -g "eth-scribble@${SCRIBBLE_VERSION}"', dockerfile)
        compose = (ROOT / "docker" / "compose.yaml").read_text()
        self.assertIn("SCRIBBLE_VERSION: ${SCRIBBLE_VERSION}", compose)

    def test_the_runner_runs_no_scribble_and_records_the_annotations(self):
        runner = (ROOT / "stages" / "03-static-analysis" / "run.sh").read_text()
        self.assertNotIn("scribble --version", runner)
        self.assertNotIn("run_tool scribble ", runner)
        self.assertIn('run_tool scribble-annotations python3 -B "$PIPELINE/stages/03-static-analysis/annotations.py"', runner)
        self.assertIn('"$ART/scribble-annotations.json"', runner)


@unittest.skipUnless(REAL_CAST, "cast is not on the PATH: the real cast is in the tools image, or Foundry 1.9.0 on the host")
class Stage3WithRealCast(support.FixtureCase):
    """End-to-end ratification with the real cast 1.9.0 and Anvil's public test key."""

    def test_real_ratification_takes_stage_3_to_go_until_entry_changes(self):
        eng = support.Engagement(self.root / "real-cast-s3")
        bin_dir = self.root / "bin"
        bin_dir.mkdir(exist_ok=True)
        fwd = bin_dir / "cast"
        fwd.write_text(FORWARD)
        fwd.chmod(fwd.stat().st_mode | stat.S_IXUSR)
        reg = registry_file(self.root)

        files = dict(GATE_FIXTURES[STAGE]["run"])
        files["solhint-report.json"] = (FIXTURES / "pipeline" / "lint-probe.json").read_text()
        files["solhint-directives.json"] = solhint_directives(["LintProbe.sol"])
        entries = [
            _suppression("solhint", "check-send-result", "src/LintProbe.sol", line_range="20-20"),
            _suppression("solhint", "avoid-tx-origin", "src/LintProbe.sol", line_range="24-24"),
        ]
        eng.write(governance.SUPPRESSIONS, entries)
        with mock.patch.object(sig, "REVIEWERS", reg), \
                mock.patch.dict(os.environ, {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}):
            signing.sign(eng.dir, "ratifications", "ledger", cast="cast")
        with mock.patch.object(sig, "REVIEWERS", reg):
            run_id = eng.run(STAGE, files)
            v = evaluate(eng, STAGE, run_id)
            self.assertEqual(v.decision(), "GO", v.failures)
            self.assertEqual(v.details["signer:ratifications"]["address"], ANVIL)
            # Mutating one justification after signing invalidates the ratification root.
            entries[0]["justification"] = "changed after signing"
            eng.write(governance.SUPPRESSIONS, entries)
            run_id2 = eng.run(STAGE, files)
            v2 = evaluate(eng, STAGE, run_id2)
        self.assertEqual(v2.decision(), "NO_GO")
        self.assertIn("sig:ratifications.payload", failed_ids(v2))
        self.assertIn("static.unsuppressed", failed_ids(v2))


class CopyForSolhint(unittest.TestCase):
    """stages/03-static-analysis/solhint_copy.py. Solhint lints a copy of the
    sources in which no comment can switch a rule off."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.src = self.root / "checkout" / "src"
        self.src.mkdir(parents=True)
        self.dest = self.root / "scratch" / "src"
        self.record = self.root / "artifacts" / "solhint-directives.json"

    def write(self, rel, data):
        path = self.src / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def prepared(self):
        return copy.prepare(self.src, self.dest, self.record)

    def refusal(self, dest=None, record=None) -> str:
        with self.assertRaises((ValueError, OSError)) as caught:
            copy.prepare(self.src, dest or self.dest, record or self.record)
        return str(caught.exception)

    def test_a_file_without_a_directive_is_copied_byte_for_byte(self):
        data = b"contract A {\n    function f() external {}\n}\n"
        self.write("A.sol", data)
        out = self.prepared()
        self.assertEqual((self.dest / "A.sol").read_bytes(), data)
        self.assertEqual((out["files_copied"], out["files_rewritten"], out["directives"]), (1, 0, []))
        self.assertEqual(json.loads(self.record.read_text()), out)

    def test_every_directive_form_is_made_inert_and_nothing_else_moves(self):
        """The forms solhint's parser looks for. A word in prose is one of them
        to solhint, so it is one of them here."""
        forms = [b"/* solhint-disable not-rely-on-time */",
                 b"// solhint-disable-next-line avoid-tx-origin",
                 b"to.send(1 ether); // solhint-disable-line",
                 b"// solhint-disable-previous-line not-rely-on-time",
                 b"// We never write solhint-disable in this repo.",
                 b"// solhint-disable avoid-tx-origin",
                 b"// solhint-enable avoid-tx-origin"]
        body = b"contract A {\n" + b"\n".join(forms) + b"\n}\n"
        self.write("A.sol", body)
        out = self.prepared()
        linted = (self.dest / "A.sol").read_bytes()
        self.assertNotIn(b"solhint-disable", linted)
        self.assertNotIn(b"solhint-enable", linted)
        self.assertEqual(linted, body.replace(b"solhint-disable", b"solhint_disable")
                         .replace(b"solhint-enable", b"solhint_enable"))
        self.assertEqual(len(linted), len(body))
        self.assertEqual(linted.count(b"\n"), body.count(b"\n"))
        self.assertEqual([d["line"] for d in out["directives"]], [2, 3, 4, 5, 6, 7, 8])
        self.assertEqual([d["text"] for d in out["directives"]][4], forms[4].decode())
        self.assertEqual((out["files_copied"], out["files_rewritten"]), (1, 1))

    def test_the_record_holds_what_a_reviewer_can_check_against_the_commit(self):
        body = b"contract A {\n // solhint-disable\n}\n"
        self.write("A.sol", body)
        self.write("deep/B.sol", b"contract B {}\n")
        out = self.prepared()
        self.assertEqual(out["source_dir"], "src")
        a, b = out["files"]
        self.assertEqual((a["file"], b["file"]), ("A.sol", "deep/B.sol"))
        self.assertEqual(a["sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(a["copy_sha256"],
                         hashlib.sha256((self.dest / "A.sol").read_bytes()).hexdigest())
        self.assertNotEqual(a["sha256"], a["copy_sha256"])
        self.assertEqual(b["sha256"], b["copy_sha256"])
        self.assertEqual(out["directives"], [{"file": "A.sol", "line": 2, "text": " // solhint-disable"}])

    def test_the_copy_keeps_the_bytes_solhint_does_not_look_at(self):
        """Line endings, a missing last newline, a byte mark, a byte that is not
        UTF-8: none of them is the rewrite's to touch."""
        crlf = b"// solhint-disable-next-line avoid-tx-origin\r\ncontract A {}\r\n"
        unterminated = b"contract B {} // solhint-disable"
        marked = b"\xef\xbb\xbf// solhint-disable\ncontract C {\xff}\n"
        for name, data in (("CRLF.sol", crlf), ("NoNewline.sol", unterminated), ("Marked.sol", marked)):
            with self.subTest(file=name):
                self.write(name, data)
                self.prepared()
                linted = (self.dest / name).read_bytes()
                self.assertEqual(linted, data.replace(b"solhint-disable", b"solhint_disable"))
                self.assertEqual(len(linted), len(data))

    def test_it_walks_as_solhints_glob_does(self):
        """`src/**/*.sol` in solhint 6.2.5 follows links to files and to
        directories, and skips every name that starts with a dot. The capture
        glob-probe.json is that glob on this tree."""
        self.write("Top.sol", b"contract Top {}\n")
        self.write(".DotFile.sol", b"contract Dot {}\n")
        self.write(".hidden/Dot.sol", b"contract Hidden {}\n")
        self.write("Notes.txt", b"not solidity\n")
        outside = self.root / "real"
        outside.mkdir()
        for name in ("Real.sol", "Nested.sol"):
            (outside / name).write_bytes(b"contract Real {}\n")
        (self.src / "Link.sol").symlink_to(os.path.join("..", "..", "real", "Real.sol"))
        (self.src / "linkdir").symlink_to(os.path.join("..", "..", "real"), target_is_directory=True)
        out = self.prepared()
        self.assertEqual(sorted(e["file"] for e in out["files"]),
                         ["Link.sol", "Top.sol", "linkdir/Nested.sol", "linkdir/Real.sol"])
        linted = json.loads((FIXTURES / "pipeline" / "glob-probe.json").read_text())
        self.assertEqual(sorted(f["filePath"] for f in linted if "ruleId" in f),
                         ["src/" + e["file"] for e in out["files"]])
        self.assertFalse((self.dest / "Notes.txt").exists())

    def test_a_link_that_loops_is_refused(self):
        self.write("A.sol", b"contract A {}\n")
        (self.src / "loop").symlink_to(self.src, target_is_directory=True)
        self.assertIn("symbolic link loop", self.refusal())
        self.assertFalse(self.record.exists())

    def test_nothing_is_written_into_the_sources(self):
        """The checkout is read-only. Each of these would have written into it,
        or read its own copy back as a source."""
        original = b"contract A {}\n // solhint-disable\n"
        self.write("A.sol", original)
        for label, dest, record in (
                ("the copy inside the sources", self.src / "copy", self.record),
                ("the copy around the sources", self.src.parent, self.record),
                ("the copy is the sources", self.src, self.record),
                ("the record inside the sources", self.dest, self.src / "r.json"),
                ("the record inside the copy", self.dest, self.dest / "r.json"),
        ):
            with self.subTest(where=label):
                self.assertRegex(self.refusal(dest, record), "overlap|record")
        self.assertEqual(sorted(p.name for p in self.src.iterdir()), ["A.sol"])
        self.assertEqual((self.src / "A.sol").read_bytes(), original)
        self.assertFalse(self.dest.exists())

    def test_a_source_directory_with_nothing_to_lint_is_refused(self):
        self.assertIn("no .sol file", self.refusal())
        self.write("Notes.txt", b"x\n")
        self.assertIn("no .sol file", self.refusal())
        with self.assertRaises((ValueError, OSError)) as caught:
            copy.prepare(self.root / "gone", self.dest, self.record)
        self.assertIn("is not a directory", str(caught.exception))
        self.assertFalse(self.record.exists())

    def test_the_record_is_what_the_binary_linted(self):
        """The committed rewritten file and record are what prepare() writes for
        the committed probe, and the two captures say what the comments hid."""
        probe = FIXTURES / "sources" / "directive-probe"
        out = copy.prepare(probe / "src", self.dest, self.record)
        self.assertEqual((self.dest / "Directives.sol").read_bytes(),
                         (probe / "rewritten" / "Directives.sol").read_bytes())
        self.assertEqual(out, json.loads((probe / "record.json").read_text()))
        self.assertEqual([f["lines"] for f in captured("directives-honoured.json")], ["34-34"])
        self.assertEqual(sorted(f["check"] for f in captured("directives-made-inert.json")),
                         ["avoid-tx-origin", "avoid-tx-origin", "avoid-tx-origin", "check-send-result",
                          "not-rely-on-time", "not-rely-on-time"])
        self.assertEqual([d["line"] for d in out["directives"]], [4, 10, 15, 24, 27, 31])


if __name__ == "__main__":
    unittest.main()
