"""Stage 3. Its evaluator is a later commit, so two things are held to account
here: the rule set solhint runs, read against the catalogue of the pinned
version and against output captured from it, and the old gate on the solhint
report, which the stage keeps until that commit."""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

import support
from hacvsp import gatecore, main as cli, pipetools, spec

ROOT = Path(__file__).resolve().parents[1]
STAGE = 3
FIXTURES = ROOT / "tests" / "fixtures" / "solhint-6.2.5"
RULES = ROOT / "stages" / "03-static-analysis" / "solhint.json"
sa = pipetools.load("sarif-aggregator")
COPY_PATH = ROOT / "stages" / "03-static-analysis" / "solhint_copy.py"
_spec = importlib.util.spec_from_file_location("solhint_copy", COPY_PATH)
copy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(copy)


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


class OldGate(support.FixtureCase):
    """Stage 3 keeps the gate it has on main until its own commit. It moved to the
    solhint report with the rest of the stage."""

    def setUp(self):
        super().setUp()
        if gatecore.has_evaluator(STAGE):
            self.skipTest("Stage 3 has an evaluator")

    def verdict(self, drop=(), **replace):
        self._n += 1
        eng = support.Engagement(self.root / f"case-{self._n}")
        files = {
            "artifacts/slither-report.json": {"results": {"detectors": []}},
            "artifacts/solhint-report.json": [],
            "artifacts/solhint-directives.json": {"source_dir": "src", "files_copied": 1, "files_rewritten": 0,
                                                  "files": [], "directives": []},
            "artifacts/static-analysis-summary.json": {
                "totals": {"unsuppressed": {"critical": 0, "high": 0, "medium": 0}},
                "invalid_suppressions": [],
                "engines": {"slither": {"report_present": True, "findings": 0},
                            "solhint": {"report_present": True, "findings": 0}}},
        }
        for rel in drop:
            del files[rel]
        files.update(replace)
        for rel, content in files.items():
            eng.write(rel, content)
        return cli._gate_eval(eng.dir, STAGE)

    def summary(self, **engines):
        base = {"totals": {"unsuppressed": {"critical": 0, "high": 0, "medium": 0}},
                "invalid_suppressions": [], "engines": dict(engines)}
        return {"artifacts/static-analysis-summary.json": base}

    def test_both_engines_clean_is_go(self):
        out = self.verdict()
        self.assertEqual(out["decision"], "GO", out["failures"])

    def test_the_solhint_report_is_required(self):
        out = self.verdict(drop=("artifacts/solhint-report.json",))
        self.assertEqual(out["decision"], "NO_GO")
        self.assertTrue(any("solhint-report.json" in f for f in out["failures"]), out["failures"])

    def test_the_record_of_directives_is_required(self):
        """Solhint lints a copy. Without the record of what the copy is and of
        the comments made inert in it, the report has nothing behind it."""
        out = self.verdict(drop=("artifacts/solhint-directives.json",))
        self.assertEqual(out["decision"], "NO_GO")
        self.assertTrue(any("solhint-directives.json" in f for f in out["failures"]), out["failures"])

    def test_an_engine_that_did_not_contribute_is_no_go(self):
        for label, solhint in (("empty", {"report_present": False}),
                               ("silent", {"findings": 0}), ("a string", "yes")):
            with self.subTest(solhint=label):
                out = self.verdict(**self.summary(slither={"report_present": True}, solhint=solhint))
                self.assertEqual(out["decision"], "NO_GO")
                self.assertIn("solhint report missing/empty", out["failures"])

    def test_a_summary_that_does_not_mention_an_engine_is_no_go(self):
        """The old check fired on an explicit false only, so an engine left out
        of the summary altogether passed as present."""
        out = self.verdict(**self.summary(slither={"report_present": True}))
        self.assertEqual(out["decision"], "NO_GO")
        self.assertIn("solhint report missing/empty", out["failures"])

    def test_an_unsuppressed_finding_blocks_at_medium_and_above(self):
        for severity in ("critical", "high", "medium"):
            with self.subTest(severity=severity):
                summary = self.summary(slither={"report_present": True},
                                       solhint={"report_present": True, "findings": 1})
                summary["artifacts/static-analysis-summary.json"]["totals"]["unsuppressed"][severity] = 1
                self.assertEqual(self.verdict(**summary)["decision"], "NO_GO")

    def test_the_retired_engines_report_is_no_evidence(self):
        """Aderyn's report and an Aderyn line in the summary are not a solhint run."""
        files = self.summary(slither={"report_present": True}, aderyn={"report_present": True})
        files["artifacts/aderyn-report.sarif"] = {"version": "2.1.0", "runs": []}
        out = self.verdict(drop=("artifacts/solhint-report.json",), **files)
        self.assertEqual(out["decision"], "NO_GO")
        self.assertIn("solhint report missing/empty", out["failures"])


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
