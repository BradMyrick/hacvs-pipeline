"""Stage 11: each engine is read from what it wrote, over the files the build lists.

solc exits 0 whatever happened, hevm prints [PASS] with a solver that is not there,
and Mythril exits 0 when it could not run. So each report is read beside the
invocation that produced it, and a run with nothing in it is never a pass."""
import json
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import evidence as ev, gatecore, governance, hevm, mythril, sig, smtchecker
from hacvsp.evidence import EvidenceError
from hacvsp import spec
from hacvsp.gates import stage_11 as gate
from support import evaluate, failed_ids
from test_gates import forge_text, stage11_files, stage11_tools
from test_sig import ANVIL, SIGNATURE, FakeCast, registry_file

STAGE = 11
ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
SOLC, HEVM, MYTHRIL = FIX / "solc-0.8.38", FIX / "hevm-0.58.0", FIX / "mythril-0.24.8"

CLEAN, SMT, MYTH = "src/CleanProbe.sol", "src/SmtProbe.sol", "src/MythProbe.sol"
BUILD_INFO = "out/build-info/probe.json"
HOLDS = "test_Proof_setThenRead"
BREAKS = "test_Proof_staysBelow100"
MYTH_ASKED = ["myth", "analyze", MYTH, "--solv", "0.8.38", "-o", "json",
              "--execution-timeout", "600", "--solver-timeout", "30000", "--strategy", "bfs"]
HEVM_ASKED = ["hevm", "test", "--prefix", "test_Proof"]


def solc_text(name: str) -> str:
    return (SOLC / name).read_text()


def hevm_text(name: str) -> str:
    return (HEVM / name).read_text()


def mythril_text(name: str) -> str:
    return (MYTHRIL / name).read_text()


def tool(name: str, exit: int = 0, **extra) -> dict:
    return {"name": name, "exit": exit, "seconds": 1.0, "tolerated": False, "reason": "", **extra}


def smt(source: str, output: str, asked: str) -> dict:
    """The two sealed files of one solc run on `source`: its input and its output."""
    return {f"smt/{source}.in.json": solc_text(f"{asked}.in.json"),
            f"smt/{source}.out.json": solc_text(output)}


def mythril_files(source: str, report: str, asked=None) -> dict:
    """The two sealed files of one Mythril run on `source`: its report and its command."""
    command = [source if a == MYTH else a for a in (MYTH_ASKED if asked is None else asked)]
    return {f"mythril/{source}.json": report, f"mythril/{source}.command.json": command}


def clean_run() -> dict:
    """The good fixture of tests/test_gates.py: one source, one proof that holds, nothing
    any engine reports."""
    return stage11_files()


CLEAN_TOOLS = stage11_tools()


class SmtcheckerReader(unittest.TestCase):
    def test_a_violation_is_judged_by_its_first_line(self):
        """Its message runs on with Counterexample: and the transaction trace."""
        out = smtchecker.parse_output(solc_text("smtprobe-all.json"))
        self.assertEqual([(v["engine"], v["line"], v["start"], v["end"]) for v in out["violations"]],
                         [("CHC", 15, 433, 446), ("CHC", 19, 509, 518)])
        self.assertIn("Assertion violation", out["violations"][0]["what"])
        self.assertEqual(out["proved_safe"], 1)
        self.assertEqual(out["compiler_warnings"], 0)

    def test_checked_arithmetic_is_a_violation_under_the_targets_spec_names(self):
        out = smtchecker.parse_output(solc_text("counter-all.json"))
        self.assertEqual([v["what"] for v in out["violations"]],
                         ["Overflow (resulting value larger than 2**256 - 1)"])

    def test_bmc_violations_have_their_own_codes_and_are_violations(self):
        out = smtchecker.parse_output(solc_text("smtprobe-bmc.json"))
        self.assertEqual([v["engine"] for v in out["violations"]], ["BMC", "BMC"])
        self.assertEqual(out["proved_safe"], 1)

    def test_with_no_solver_the_output_is_clean_and_says_why(self):
        for name in ("smtprobe-nosolver.json", "smtprobe-eld.json", "smtprobe-all-nosolver.json",
                     "smtprobe-bmc-nosolver.json"):
            with self.subTest(fixture=name):
                out = smtchecker.parse_output(solc_text(name))
                self.assertEqual(out["violations"], [], name)
                self.assertEqual(out["proved_safe"], 0, name)
                self.assertTrue(out["solver_unavailable"], name)
                self.assertEqual(out["contracts"], ["src/SmtProbe.sol:SmtProbe"], name)

    def test_pointed_at_a_contract_that_is_not_there_it_checks_nothing(self):
        out = smtchecker.parse_output(solc_text("smtprobe-no-such-contract.json"))
        self.assertEqual(len(out["misconfigured"]), 1)
        self.assertEqual((out["violations"], out["proved_safe"]), ([], 0))

    def test_a_file_that_does_not_compile_is_a_compile_error(self):
        out = smtchecker.parse_output(solc_text("broken.json"))
        self.assertEqual(len(out["compile_errors"]), 1)
        self.assertIn("ParserError", out["compile_errors"][0])
        self.assertEqual(out["contracts"], [])

    def test_the_compilers_own_warnings_are_counted_and_not_judged(self):
        out = smtchecker.parse_output(solc_text("mythprobe-none.json"))
        self.assertEqual(out["compiler_warnings"], 3)
        self.assertEqual(out["violations"], [])

    def test_the_input_says_what_was_asked(self):
        asked = smtchecker.parse_input(solc_text("cleanprobe-all.in.json"))
        self.assertEqual(asked, {"sources": [CLEAN], "engine": "all",
                                 "targets": ["assert", "underflow", "overflow", "divByZero", "balance"],
                                 "solvers": ["z3"], "timeout": 120000, "contracts": None})

    def test_an_input_with_the_checker_off_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "no settings.modelChecker"):
            smtchecker.parse_input(json.dumps({"sources": {CLEAN: {"content": "contract A {}"}},
                                               "settings": {}}))

    def test_an_input_limiting_the_checker_says_so(self):
        asked = smtchecker.parse_input(solc_text("smtprobe-no-such-contract.in.json"))
        self.assertEqual(asked["contracts"], {SMT: ["NoSuchContract"]})

    def test_an_empty_or_unparseable_output_is_an_error(self):
        for text in ("", "  \n", "{not json", '{"contracts": {}}'):
            with self.subTest(text=text), self.assertRaises(EvidenceError):
                smtchecker.parse_output(text)

    def test_an_entry_this_reader_does_not_know_is_an_error(self):
        out = json.loads(solc_text("cleanprobe-all.json"))
        out["errors"].append({"component": "general", "errorCode": "1218", "formattedMessage": "Warning: x",
                              "message": "A warning this reader has not seen", "severity": "warning",
                              "type": "Warning"})
        with self.assertRaisesRegex(EvidenceError, "is an entry this reader does not know"):
            smtchecker.parse_output(json.dumps(out))

    def test_an_output_with_no_entry_to_write_holds_no_errors_array(self):
        """solc 0.9.0 leaves the array out when it has nothing to report (captured 2026-12-15,
        tests/fixtures/solc-0.9.0/stdmath-all.json). The files it compiled are still named,
        and an output naming none is refused as before."""
        out = smtchecker.parse_output((FIX / "solc-0.9.0" / "stdmath-all.json").read_text())
        self.assertEqual({k: out[k] for k in ("violations", "proved_safe", "notices", "compile_errors",
                                              "misconfigured", "solver_unavailable")},
                         {"violations": [], "proved_safe": 0, "notices": [], "compile_errors": [],
                          "misconfigured": [], "solver_unavailable": []})
        self.assertEqual((out["contracts"], out["sources"]),
                         (["lib/forge-std/src/StdMath.sol:stdMath"], ["lib/forge-std/src/StdMath.sol"]))
        # The result says so, and it is not a pass: it holds no violation and nothing proved
        # safe, which the gate reads as having evaluated nothing.
        self.assertTrue(out["no_errors_array"])
        self.assertFalse(smtchecker.parse_output(solc_text("cleanprobe-all.json"))["no_errors_array"])
        with self.assertRaisesRegex(EvidenceError, "holds no errors array"):
            smtchecker.parse_output(json.dumps({"sources": {}}))

    def test_the_compiler_refusing_the_request_is_a_misconfiguration(self):
        """solc 0.9.0 refuses the bmc engine with a JSONError and compiles nothing (captured
        2026-12-15, tests/fixtures/solc-0.9.0/smtprobe-bmc.json). Nothing in the source is at fault."""
        out = smtchecker.parse_output((FIX / "solc-0.9.0" / "smtprobe-bmc.json").read_text())
        self.assertEqual(out["misconfigured"], ["Invalid model checker engine requested."])
        for key in ("compile_errors", "contracts", "sources", "violations", "notices"):
            with self.subTest(key=key):
                self.assertEqual(out[key], [])

    def test_a_checker_warning_in_a_shape_this_reader_does_not_know_is_an_error(self):
        out = json.loads(solc_text("cleanprobe-all.json"))
        out["errors"].append({"component": "general", "errorCode": "6328", "formattedMessage": "Warning: x",
                              "message": "CHC: Something else, in a shape nobody captured", "severity": "warning",
                              "type": "Warning"})
        with self.assertRaisesRegex(EvidenceError, "shape this reader does not know"):
            smtchecker.parse_output(json.dumps(out))


class HevmReader(unittest.TestCase):
    def test_both_verdicts_and_the_counterexample(self):
        report = hevm.parse_report(hevm_text("both.txt"))
        self.assertEqual(report["checking"], [(2, "test/proofs/ProofProbe.t.sol:ProofProbe")])
        self.assertEqual(report["announced"], [BREAKS, HOLDS])
        self.assertEqual(report["args"], {BREAKS: ["uint256"], HOLDS: ["uint256"]})
        self.assertEqual(report["verdicts"], [("FAIL", BREAKS), ("PASS", HOLDS)])
        self.assertEqual(report["warnings"], [])
        counter = report["counterexamples"][BREAKS]
        self.assertIn("Counterexample:   [validated]", counter)
        self.assertIn("calldata: test_Proof_staysBelow100(128)", counter)

    def test_a_run_that_could_not_finish_is_known_by_its_warnings(self):
        report = hevm.parse_report(hevm_text("depth-limited.txt"))
        self.assertEqual(len(report["warnings"]), 2)
        self.assertEqual(report["warnings"][0], f"{BREAKS} all branches reverted")
        self.assertIn("only able to partially explore", report["warnings"][1])
        self.assertIn("Branches too deep", report["warnings"][1])

    def test_the_solvers_own_message_under_a_warning_is_kept(self):
        report = hevm.parse_report(hevm_text("solver-missing.txt"))
        self.assertEqual(len(report["warnings"]), 1)
        self.assertIn("SMT solver says", report["warnings"][0])
        self.assertIn("cvc5: 1: exec: cvc5: not found", report["warnings"][0])
        # The proof that holds prints PASS with a solver that is not there.
        self.assertEqual(report["passed"], [HOLDS])

    def test_a_report_with_no_line_is_empty(self):
        report = hevm.parse_report(hevm_text("nothing.txt"))
        self.assertEqual(report, {"checking": [], "announced": [], "args": {}, "verdicts": [],
                                  "passed": [], "failed": [], "warnings": [], "counterexamples": {}})

    def test_a_report_hevm_could_not_run_for_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "could not run"):
            hevm.parse_report(hevm_text("no-ast.txt"))

    def test_two_contracts_each_get_a_checking_line(self):
        report = hevm.parse_report(hevm_text("two-contracts.txt"))
        self.assertEqual(report["checking"], [(1, "test/proofs/BreaksProbe.t.sol:BreaksProbe"),
                                              (1, "test/proofs/HoldsProbe.t.sol:HoldsProbe")])
        self.assertEqual(report["announced"], [BREAKS, HOLDS])
        self.assertEqual(report["failed"], [BREAKS])

    def test_a_trace_tree_is_detail_and_no_test(self):
        report = hevm.parse_report(hevm_text("verb-2.txt"))
        self.assertEqual(report["announced"], [BREAKS, HOLDS])
        self.assertEqual(len(report["verdicts"]), 2)

    def test_a_status_in_brackets_this_reader_does_not_know_is_an_error(self):
        text = hevm_text("both.txt").replace("[FAIL]", "[ERROR]")
        with self.assertRaisesRegex(EvidenceError, "status in brackets this reader does not know"):
            hevm.parse_report(text)

    def test_a_line_in_a_shape_this_reader_does_not_know_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "is in a shape this reader does not know"):
            hevm.parse_report(hevm_text("holds-only.txt") + "something hevm never wrote\n")

    def test_a_test_line_in_a_shape_this_reader_does_not_know_is_an_error(self):
        text = hevm_text("holds-only.txt").replace(f"{HOLDS}(uint256)", "a test with spaces in it")
        with self.assertRaisesRegex(EvidenceError, "about a test in a shape"):
            hevm.parse_report(text)


    def test_the_cheat_code_hevm_does_not_know_is_kept_under_the_warning_line(self):
        """hevm 0.58.0 on a proof that deploys its target with `new`, as forge 1.9.0 builds it
        (dynamic test linking on)."""
        report = hevm.parse_report(hevm_text("deploy-code-not-recognized.txt"))
        self.assertEqual(report["passed"], ["test_Proof_setThenRead"])
        self.assertEqual(report["failed"], ["test_Proof_deployAndSet"])
        self.assertEqual(len(report["warnings"]), 2)
        self.assertTrue(any("Cheat code not recognized: 0x9a8325a0" in w for w in report["warnings"]),
                        report["warnings"])

    def test_with_the_linking_off_the_same_proof_passes(self):
        report = hevm.parse_report(hevm_text("deploy-with-linking-off.txt"))
        self.assertEqual(report["passed"], ["test_Proof_deployAndSet", "test_Proof_setThenRead"])
        self.assertEqual(report["failed"], [])
        self.assertEqual(report["warnings"], [])


class MythrilReader(unittest.TestCase):
    def test_a_clean_report(self):
        self.assertEqual(mythril.parse_report(mythril_text("clean-probe.json")),
                         {"success": True, "error": None, "issues": []})

    def test_issues_are_placed_on_a_file_and_a_line(self):
        report = mythril.parse_report(mythril_text("probe.json"))
        self.assertEqual([(i["id"], i["severity"], i["line"]) for i in report["issues"]],
                         [("SWC-106", "High", 25), ("SWC-104", "Medium", 15), ("SWC-105", "High", 15),
                          ("SWC-107", "Low", 16), ("SWC-113", "Low", 16), ("SWC-104", "Medium", 16),
                          ("SWC-105", "High", 16)])
        self.assertEqual(report["issues"][0]["function"], "destroy(address)")
        self.assertEqual([i["severity"] for i in report["issues"]],
                         ["High", "Medium", "High", "Low", "Low", "Medium", "High"])

    def test_a_run_that_failed_says_so(self):
        for name in ("parse-error.json", "unresolved-import.json", "solc-json-as-text.json"):
            with self.subTest(fixture=name):
                report = mythril.parse_report(mythril_text(name))
                self.assertEqual((report["success"], report["issues"]), (False, []))
                self.assertTrue(report["error"])

    def test_a_report_that_failed_with_no_message_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "gives no error message"):
            mythril.parse_report(json.dumps({"success": False, "error": None, "issues": []}))

    def test_a_report_that_succeeded_with_an_error_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "carries an error"):
            mythril.parse_report(json.dumps({"success": True, "error": "x", "issues": []}))

    def test_a_report_without_its_three_keys_is_an_error(self):
        for text in ("", "\n", "not json", '{"issues": []}', "[{}]", '{"success": true}'):
            with self.subTest(text=text), self.assertRaises(EvidenceError):
                mythril.parse_report(text)

    def test_a_severity_this_reader_does_not_know_is_an_error(self):
        report = json.loads(mythril_text("probe.json"))
        report["issues"][0]["severity"] = "Critical"
        with self.assertRaisesRegex(EvidenceError, "severity 'Critical'"):
            mythril.parse_report(json.dumps(report))

    def test_an_issue_that_cannot_be_placed_is_an_error(self):
        report = json.loads(mythril_text("probe.json"))
        report["issues"][0]["lineno"] = None
        with self.assertRaisesRegex(EvidenceError, "lineno None"):
            mythril.parse_report(json.dumps(report))


class Stage11(support.FixtureCase):
    def verdict(self, files=None, tools=CLEAN_TOOLS, run=None, **engagement):
        files = clean_run() if files is None else files
        eng, run_id = self.build(STAGE, files, tools=[dict(t) for t in tools], run=run, **engagement)
        return evaluate(eng, STAGE, run_id)

    def check(self, verdict, id):
        return next(c for c in verdict.checks if c.id == id)

    def probes(self, **more) -> dict:
        """A build whose src holds three sources, two with something to find."""
        return {BUILD_INFO: forge_text("build-info-probes.json"), **more}

    # ---- the compiler the client's build used ----

    def built_by(self, version: str) -> dict:
        """The clean run, with its sealed build made by `version` and both analyses naming it."""
        files = clean_run()
        files[BUILD_INFO] = forge_text("build-info-proofs-holds.json").replace(
            '"solcVersion":"0.8.38"', f'"solcVersion":"{version}"')
        files[f"mythril/{CLEAN}.command.json"] = [a if a != "0.8.38" else version
                                                  for a in files[f"mythril/{CLEAN}.command.json"]]
        files[f"smt/{CLEAN}.command.json"] = [spec.solc_path(version), "--standard-json",
                                              "--base-path", ".", "--allow-paths", "/work"]
        return files

    def table_with(self, version: str) -> dict:
        """A pin table that carries the default and one more."""
        pins = dict(spec.load_pins())
        key = "SOLC_" + version.replace(".", "_")
        return {**pins, "SOLC_VERSIONS": f"{pins['SOLC_VERSION']} {version}",
                f"{key}_COMMIT": "commit.01234567", f"{key}_SHA256": "a" * 64}

    def test_a_run_without_the_smtchecker_s_command_is_no_go(self):
        """The SMTChecker's output says nothing of its compiler. Without the command, the gate
        cannot know which ran."""
        files = clean_run()
        del files[f"smt/{CLEAN}.command.json"]
        verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertEqual(self.check(verdict, f"smt:{CLEAN}.command").detail,
                         f"smt/{CLEAN}.command.json is missing: the run does not say which "
                         "compiler ran the SMTChecker")

    def test_a_build_by_a_second_carried_compiler_passes_when_both_analyses_name_it(self):
        with mock.patch.object(spec, "load_pins", return_value=self.table_with("0.8.39")):
            verdict = self.verdict(self.built_by("0.8.39"))
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertTrue(self.check(verdict, "analysis.compiler").ok)

    def test_mythril_asked_for_the_default_instead_of_the_build_s_compiler_is_no_go(self):
        files = self.built_by("0.8.39")
        files[f"mythril/{CLEAN}.command.json"] = [a if a != "0.8.39" else "0.8.38"
                                                  for a in files[f"mythril/{CLEAN}.command.json"]]
        with mock.patch.object(spec, "load_pins", return_value=self.table_with("0.8.39")):
            verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertEqual(self.check(verdict, f"mythril:{CLEAN}.asked").detail,
                         "--solv is '0.8.38', and the build was made with 0.8.39")

    def test_the_smtchecker_run_with_the_default_instead_of_the_build_s_compiler_is_no_go(self):
        files = self.built_by("0.8.39")
        files[f"smt/{CLEAN}.command.json"] = [spec.solc_path("0.8.38"), "--standard-json",
                                              "--base-path", ".", "--allow-paths", "/work"]
        with mock.patch.object(spec, "load_pins", return_value=self.table_with("0.8.39")):
            verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertEqual(self.check(verdict, f"smt:{CLEAN}.command").detail,
                         f"it runs {spec.solc_path('0.8.38')}, not solc 0.8.39 at "
                         f"{spec.solc_path('0.8.39')}, the compiler the client's build used")

    def test_a_sealed_build_that_cannot_be_read_raises_rather_than_name_no_compiler(self):
        """An empty list would read as "no compiler". The truth is that it is unknown."""
        eng, run_id = self.build(STAGE, {BUILD_INFO: "{ not json"}, tools=[dict(t) for t in CLEAN_TOOLS])
        with self.assertRaises(EvidenceError):
            gatecore.compilers_of(ev.open_run(eng.dir, STAGE, run_id))

    def test_a_sealed_build_by_two_compilers_is_no_go(self):
        files = clean_run()
        files["out/build-info/other.json"] = forge_text("build-info-proofs-holds.json").replace(
            '"solcVersion":"0.8.38"', '"solcVersion":"0.8.39"')
        with mock.patch.object(spec, "load_pins", return_value=self.table_with("0.8.39")):
            verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertEqual(self.check(verdict, "analysis.compiler").detail,
                         "the sealed build-info names 2 compiler(s) (0.8.38, 0.8.39); this "
                         "stage analyses with the one the client's build used")

    # ---- the build the runner ran ----

    def test_a_run_that_does_not_say_how_it_was_built_is_no_go(self):
        files = clean_run()
        del files["forge-build-command.json"]
        verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertEqual(self.check(verdict, "build.forge_command").detail,
                         "forge-build-command.json is missing: the run does not say how its "
                         "build was made")

    def test_a_build_with_the_linking_on_is_no_go_and_says_what_hevm_cannot_follow(self):
        files = clean_run()
        files["forge-build-command.json"] = ["env", "forge", "build", "--build-info", "--ast", "--force"]
        verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("FOUNDRY_DYNAMIC_TEST_LINKING=false", self.check(verdict, "build.forge_command").detail)
        self.assertIn("hevm cannot follow a proof's own `new`", self.check(verdict, "build.forge_command").detail)

    def test_a_proof_hevm_could_not_explore_is_no_go_and_the_cheat_code_is_named(self):
        """Captured 2026-12-15: the gate refused this run before the runner changed, and one
        of its checks said why. That is what keeps a wrong build from passing silently."""
        files = clean_run()
        files["hevm-report.txt"] = hevm_text("deploy-code-not-recognized.txt")
        verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("Cheat code not recognized: 0x9a8325a0", self.check(verdict, "hevm.finished").detail)

    # ---- a run with nothing to report ----

    def test_a_clean_run_is_go(self):
        verdict = self.verdict()
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.dry_run, [])
        self.assertEqual(verdict.details["smtchecker"],
                         {"files": 1, "evaluated": 1, "violations": 0, "in_imported_files": 0,
                          "did_not_finish": []})
        self.assertEqual(verdict.details["mythril"],
                         {"files": 1, "analyzed": 1, "unsuppressed": 0, "not_analyzed": [],
                          "did_not_finish": []})
        self.assertEqual(verdict.details["hevm"], {"corpus": [HOLDS], "announced": [HOLDS],
                                                   "passed": [HOLDS], "failed": [], "warnings": 0})

    def test_the_targets_come_from_spec(self):
        spec = json.loads((ROOT / "SPEC.json").read_text())
        stage = next(s for s in spec["stages"] if s["order"] == 11)
        smt = next(t for t in stage["software"] if t["name"] == "solc SMTChecker")["flags"]
        self.assertEqual(gate.smt_target(), (smt[smt.index("--model-checker-engine") + 1],
                                             smt[smt.index("--model-checker-targets") + 1].split(","),
                                             int(smt[smt.index("--model-checker-timeout") + 1])))
        self.assertEqual(gate.smt_target(), ("chc", ["assert"], 120000))
        self.assertEqual(gate.mythril_target(), (600, 30000, "bfs"))

    # ---- SMTChecker ----

    def test_a_violation_is_no_go_and_names_file_line_and_kind(self):
        files = self.probes(**smt(SMT, "smtprobe-chc-assert.json", "smtprobe-chc-assert"))
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}")])
        self.assertEqual(verdict.decision(), "NO_GO")
        said = self.check(verdict, "smt.violations").detail
        self.assertIn(f"{SMT}:15 CHC: Assertion violation", said)

    def test_with_no_solver_it_is_no_go_though_the_output_is_clean(self):
        files = self.probes(**smt(SMT, "smtprobe-nosolver.json", "smtprobe-chc"))
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}")])
        id = f"smt:{SMT}.solver"
        self.assertIn(id, failed_ids(verdict))
        self.assertIn("Solver z3 was selected for SMTChecker but it is not available",
                      self.check(verdict, id).detail)

    def test_pointed_at_a_contract_that_is_not_there_is_no_go(self):
        files = self.probes(**smt(SMT, "smtprobe-no-such-contract.json", "smtprobe-no-such-contract"))
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}")])
        self.assertIn(f"smt:{SMT}.configured", failed_ids(verdict))
        self.assertIn(f"smt:{SMT}.asked", failed_ids(verdict))

    def test_a_file_that_did_not_compile_is_no_go(self):
        files = self.probes(**smt(SMT, "broken.json", "smtprobe-chc"))
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}")])
        self.assertIn(f"smt:{SMT}.compiled", failed_ids(verdict))

    def test_an_output_about_another_file_is_no_go(self):
        files = self.probes(**smt(CLEAN, "smtprobe-all.json", "smtprobe-all"))
        verdict = self.verdict(files, tools=[tool(f"solc {CLEAN}")])
        self.assertIn(f"smt:{CLEAN}.about", failed_ids(verdict))

    def test_an_engine_other_than_the_one_spec_asks_for_is_no_go(self):
        files = self.probes(**smt(CLEAN, "cleanprobe-all.json", "cleanprobe-all"))
        verdict = self.verdict(files, tools=[tool(f"solc {CLEAN}")])
        self.assertIn(f"smt:{CLEAN}.asked", failed_ids(verdict))
        self.assertIn("engine is 'all', and SPEC asks for 'chc'", self.check(verdict, f"smt:{CLEAN}.asked").detail)

    def test_a_shorter_solver_timeout_than_spec_s_is_no_go(self):
        files = self.probes(**smt(CLEAN, "cleanprobe-chc-assert.json", "cleanprobe-chc-assert"))
        files[f"smt/{CLEAN}.in.json"] = files[f"smt/{CLEAN}.in.json"].replace('"timeout": 120000', '"timeout": 1200')
        verdict = self.verdict(files, tools=[tool(f"solc {CLEAN}")])
        self.assertIn("solver timeout is 1200 ms, and SPEC asks for at least 120000",
                      self.check(verdict, f"smt:{CLEAN}.asked").detail)

    def test_a_run_killed_by_its_bound_is_no_go_and_names_the_file(self):
        files = self.probes(**smt(SMT, "smtprobe-chc-assert.json", "smtprobe-chc-assert"))
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}", exit=124)])
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn(f"{SMT}: solc was killed with exit 124",
                      self.check(verdict, "smt.finished").detail)

    def test_a_killed_run_is_failed_even_with_an_exception(self):
        """A run that did not finish counts as failed, and nothing excuses it."""
        files = self.probes(**smt(SMT, "smtprobe-chc-assert.json", "smtprobe-chc-assert"))
        entry = {"tool": "solc-smtchecker", "finding_id": "analysis-error", "file": SMT,
                 "kind": "analysis", "justification": "the file imports a library the checker "
                 "cannot get through", "reviewer": "the auditor", "commit": support.COMMIT}
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}", exit=124)],
                               **{"governance/EXCEPTIONS.json": [entry]})
        self.assertIn("smt.finished", failed_ids(verdict))
        self.assertNotIn("exceptions.ratified", failed_ids(verdict))

    def test_a_tolerated_solc_run_is_not_evidence(self):
        files = self.probes(**smt(CLEAN, "cleanprobe-chc-assert.json", "cleanprobe-chc-assert"))
        verdict = self.verdict(files, tools=[tool(f"solc {CLEAN}", tolerated=True, reason="timed out")])
        self.assertIn(f"smt:{CLEAN}.exit", failed_ids(verdict))

    def test_a_checker_that_evaluated_nothing_with_no_clean_files_is_no_go(self):
        files = self.probes(**smt(MYTH, "mythprobe-none.json", "mythprobe-none"))
        verdict = self.verdict(files, tools=[tool(f"solc {MYTH}")])
        self.assertIn("smt.evaluated", failed_ids(verdict))

    def test_a_repo_with_no_assert_passes_smt_evaluated_as_none_to_check(self):
        """Q12: under chc + assert targets, a file with no assert compiles cleanly with z3
        and passes smt.evaluated as 'none to check'."""
        files = {
            **clean_run(),
            f"smt/{CLEAN}.in.json": solc_text("mythprobe-chc-assert.in.json").replace(MYTH, CLEAN),
            f"smt/{CLEAN}.out.json": solc_text("mythprobe-chc-assert.json").replace(MYTH, CLEAN),
        }
        verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertIn("none to check", self.check(verdict, "smt.evaluated").detail)

    def test_a_source_with_no_sealed_run_is_no_go(self):
        verdict = self.verdict(self.probes(), tools=[])
        named = " ".join(verdict.failures)
        for source in (CLEAN, SMT, MYTH):
            self.assertIn(f"smt/{source}.in.json", named)
            self.assertIn(f"mythril/{source}.json", named)

    # ---- hevm ----

    def two_proofs(self, report: str, exit: int = 1) -> dict:
        return {BUILD_INFO: forge_text("build-info-proofs-two.json"),
                "hevm-report.txt": hevm_text(report), "hevm-command.json": list(HEVM_ASKED)}

    def test_a_failed_proof_is_no_go_and_shows_its_counterexample(self):
        verdict = self.verdict(self.two_proofs("two-contracts.txt"), tools=[tool("z3"), tool("hevm", exit=1)])
        self.assertEqual(verdict.decision(), "NO_GO")
        said = self.check(verdict, "hevm.none_failed").detail
        self.assertIn(BREAKS, said)
        self.assertIn("calldata: test_Proof_staysBelow100(128)", said)

    def test_a_proof_hevm_never_announced_is_no_go(self):
        """The build states two. hevm's report names one, and says one."""
        verdict = self.verdict(self.two_proofs("holds-only.txt"), tools=[tool("z3"), tool("hevm")])
        self.assertIn("hevm.every_proof_ran", failed_ids(verdict))
        self.assertIn(f"never announced: ['{BREAKS}']", self.check(verdict, "hevm.every_proof_ran").detail)

    def test_hevm_writing_nothing_is_no_go(self):
        files = {**clean_run(), "hevm-report.txt": hevm_text("nothing.txt")}
        verdict = self.verdict(files)
        self.assertIn("hevm.every_proof_ran", failed_ids(verdict))
        self.assertIn(f"hevm announced no test; the build has 1", self.check(verdict, "hevm.every_proof_ran").detail)
        self.assertIn("hevm.announced", failed_ids(verdict))

    def test_a_build_with_no_proof_function_is_no_go(self):
        files = self.probes(**{**smt(CLEAN, "cleanprobe-all.json", "cleanprobe-all"),
                              **mythril_files(CLEAN, mythril_text("clean-probe.json")),
                              "hevm-report.txt": hevm_text("nothing.txt"),
                              "hevm-command.json": list(HEVM_ASKED)})
        verdict = self.verdict(files, tools=[tool("z3"), tool("hevm"), tool(f"solc {CLEAN}"),
                                             tool(f"mythril {CLEAN}")])
        self.assertIn("hevm.corpus", failed_ids(verdict))

    def test_a_run_that_could_not_finish_is_no_go(self):
        files = self.two_proofs("depth-limited.txt")
        verdict = self.verdict(files, tools=[tool("z3"), tool("hevm", exit=1)])
        self.assertIn("hevm.finished", failed_ids(verdict))
        self.assertIn("all branches reverted", self.check(verdict, "hevm.finished").detail)

    def test_a_pass_with_a_solver_that_is_not_there_is_no_go(self):
        files = self.two_proofs("solver-missing.txt")
        verdict = self.verdict(files, tools=[tool("z3"), tool("hevm", exit=1)])
        self.assertIn("hevm.finished", failed_ids(verdict))
        self.assertIn("SMT solver says", self.check(verdict, "hevm.finished").detail)

    def test_z3_must_be_recorded_with_exit_zero(self):
        verdict = self.verdict(tools=[t for t in CLEAN_TOOLS if t["name"] != "z3"])
        self.assertIn("hevm.solver.ran", failed_ids(verdict))
        verdict = self.verdict(tools=[tool("z3", exit=1)] + CLEAN_TOOLS[1:])
        self.assertIn("hevm.solver", failed_ids(verdict))

    def test_an_option_this_gate_has_not_read_is_no_go(self):
        files = {**clean_run(), "hevm-command.json": HEVM_ASKED + ["--max-depth", "2"]}
        verdict = self.verdict(files)
        self.assertIn("hevm.options", failed_ids(verdict))

    def test_hevm_that_cannot_read_the_project_is_no_go(self):
        files = {**clean_run(), "hevm-report.txt": hevm_text("no-ast.txt")}
        verdict = self.verdict(files, tools=[tool("z3"), tool("hevm", exit=1)] + CLEAN_TOOLS[1:3])
        self.assertIn("hevm.report", failed_ids(verdict))

    def test_a_verdict_for_a_test_hevm_never_announced_is_no_go(self):
        report = "".join(line + "\n" for line in hevm_text("holds-only.txt").splitlines()
                         if "RUNNING" not in line)
        verdict = self.verdict({**clean_run(), "hevm-report.txt": report})
        self.assertIn("hevm.verdicts", failed_ids(verdict))
        self.assertIn("hevm.announced", failed_ids(verdict))

    def test_a_second_hevm_record_cannot_be_tied_to_the_report(self):
        verdict = self.verdict(tools=CLEAN_TOOLS + [tool("hevm")])
        self.assertIn("hevm.ran", failed_ids(verdict))

    def test_hevm_that_exited_non_zero_is_no_go_even_with_a_pass_report(self):
        verdict = self.verdict(tools=[tool("z3"), tool("hevm", exit=1)] + CLEAN_TOOLS[1:2] + CLEAN_TOOLS[3:])
        self.assertIn("hevm.exit", failed_ids(verdict))

    # ---- Mythril ----

    def mythril_run(self, report: str, exit: int, asked=None, tools=(), **engagement):
        files = self.probes(**mythril_files(MYTH, mythril_text(report), asked))
        return self.verdict(files, tools=[tool(f"mythril {MYTH}", exit=exit), *tools], **engagement)

    def test_a_high_issue_is_no_go_and_names_file_line_and_id(self):
        verdict = self.mythril_run("probe.json", exit=1)
        self.assertEqual(verdict.decision(), "NO_GO")
        said = self.check(verdict, "mythril.issues").detail
        self.assertIn(f"{MYTH}:25 SWC-106 (High) in MythProbe.destroy(address)", said)
        self.assertIn(f"{MYTH}:15 SWC-104 (Medium)", said)
        self.assertEqual(verdict.details["mythril"]["unsuppressed"], 7)

    def test_a_low_issue_blocks_like_any_other(self):
        """SPEC asks for zero unmitigated issues and names no severity."""
        report = json.loads(mythril_text("probe.json"))
        report["issues"] = [i for i in report["issues"] if i["severity"] == "Low"]
        files = self.probes(**mythril_files(MYTH, json.dumps(report)))
        verdict = self.verdict(files, tools=[tool(f"mythril {MYTH}", exit=1), tool("z3")])
        self.assertIn("mythril.issues", failed_ids(verdict))
        self.assertIn(f"{MYTH}:16 SWC-107 (Low)", self.check(verdict, "mythril.issues").detail)
        self.assertNotIn("mythril.analyzed", failed_ids(verdict))

    def test_an_error_is_no_go_and_names_its_first_line(self):
        verdict = self.mythril_run("parse-error.json", exit=0)
        self.assertIn("mythril.analyzed", failed_ids(verdict))
        self.assertIn(f"{MYTH}: Solc experienced a fatal error.",
                      self.check(verdict, "mythril.analyzed").detail)

    def test_a_killed_run_is_no_go_and_is_failed_even_with_an_exception(self):
        entry = {"tool": "mythril", "finding_id": "analysis-error", "file": MYTH, "kind": "analysis",
                 "justification": "x", "reviewer": "y", "commit": support.COMMIT}
        verdict = self.mythril_run("killed.txt", exit=137, tools=[tool("z3")],
                                   **{"governance/EXCEPTIONS.json": [entry]})
        self.assertIn(f"{MYTH}: myth was killed with exit 137",
                      self.check(verdict, "mythril.finished").detail)
        self.assertNotIn("exceptions.ratified", failed_ids(verdict))

    def test_a_killed_run_with_no_report_is_still_named_as_killed(self):
        """It is the exit code that says so, and it is read before the report."""
        files = self.probes(**mythril_files(MYTH, ""))
        verdict = self.verdict(files, tools=[tool(f"mythril {MYTH}", exit=124)])
        self.assertIn(f"{MYTH}: myth was killed with exit 124",
                      self.check(verdict, "mythril.finished").detail)

    def test_an_exit_that_disagrees_with_the_issues_is_no_go(self):
        verdict = self.mythril_run("clean-probe.json", exit=1)
        self.assertIn(f"mythril:{MYTH}.exit", failed_ids(verdict))
        verdict = self.mythril_run("probe.json", exit=0)
        self.assertIn(f"mythril:{MYTH}.exit", failed_ids(verdict))

    def test_a_command_below_spec_s_timeouts_is_no_go(self):
        asked = [a if a != "600" else "420" for a in MYTH_ASKED]
        verdict = self.mythril_run("clean-probe.json", exit=0, asked=asked)
        self.assertIn(f"mythril:{MYTH}.asked", failed_ids(verdict))
        self.assertIn("--execution-timeout is '420', and SPEC asks for at least 600",
                      self.check(verdict, f"mythril:{MYTH}.asked").detail)

    def test_an_option_this_gate_has_not_read_is_no_go_for_mythril(self):
        verdict = self.mythril_run("clean-probe.json", exit=0, asked=MYTH_ASKED + ["--aer"])
        self.assertIn(f"mythril:{MYTH}.asked", failed_ids(verdict))

    def test_the_command_must_name_the_file_of_its_report(self):
        asked = [CLEAN if a == MYTH else a for a in MYTH_ASKED]
        verdict = self.mythril_run("clean-probe.json", exit=0, asked=asked)
        self.assertIn(f"it runs ['myth', 'analyze', '{CLEAN}'], not myth analyze {MYTH}",
                      self.check(verdict, f"mythril:{MYTH}.asked").detail)

    def test_a_tolerated_mythril_run_is_not_evidence(self):
        files = self.probes(**mythril_files(MYTH, mythril_text("clean-probe.json")))
        verdict = self.verdict(files, tools=[tool(f"mythril {MYTH}", tolerated=True, reason="x")])
        self.assertIn(f"mythril:{MYTH}.exit", failed_ids(verdict))

    def test_only_the_exit_myth_gives_with_an_issue_is_a_tolerated_run(self):
        """Any other tolerated run did not finish, whatever its words."""
        issue_report = mythril_text("probe.json")
        for label, record, report in (
                ("exit 1, the words, no issue in the report",
                 tool(f"mythril {MYTH}", exit=1, tolerated=True, reason=gate.MYTHRIL_ISSUES_EXIT),
                 "clean-probe.json"),
                ("exit 0 with the words",
                 tool(f"mythril {MYTH}", exit=0, tolerated=True, reason=gate.MYTHRIL_ISSUES_EXIT), "probe.json"),
                ("exit 1 with other words", tool(f"mythril {MYTH}", exit=1, tolerated=True, reason="x"), "probe.json"),
                ("exit 2 with the words",
                 tool(f"mythril {MYTH}", exit=2, tolerated=True, reason=gate.MYTHRIL_ISSUES_EXIT), "probe.json"),
                ("the words, a report myth could not make",
                 tool(f"mythril {MYTH}", exit=1, tolerated=True, reason=gate.MYTHRIL_ISSUES_EXIT), "parse-error.json")):
            with self.subTest(run=label):
                files = self.probes(**mythril_files(MYTH, mythril_text(report)))
                verdict = self.verdict(files, tools=[record])
                self.assertIn(f"mythril:{MYTH}.exit", failed_ids(verdict))
                self.assertIn("myth was tolerated", self.check(verdict, f"mythril:{MYTH}.exit").detail)

    def ratified(self, files, tools, entry):
        """The verdict over a run whose one suppression a registered auditor ratified."""
        self._n += 1
        eng = support.Engagement(self.root / f"case-{self._n}")
        eng.write(governance.SUPPRESSIONS, [entry])
        fields = {"engagement": "demo", "repo": "https://example.invalid/demo",
                  "commit": sig.commit32(support.COMMIT),
                  "suppressionRoot": governance.root_of([entry]),
                  "exceptionsRoot": governance.root_of([], "exception")}
        eng.write("signatures/ratifications.eip712.json",
                  sig.typed_data(sig.RATIFICATION, {**fields, "issuedAt": 1700000000}))
        eng.write("signatures/ratifications.sig", SIGNATURE + "\n")
        run_id = eng.run(STAGE, files, tools=tools)
        cast = FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
        with support.tmpdir() as reg_dir, \
                mock.patch.object(governance.sig, "REVIEWERS", registry_file(reg_dir)), \
                mock.patch.object(governance.sig.subprocess, "run", cast):
            return evaluate(eng, STAGE, run_id)

    def test_a_ratified_suppression_takes_a_run_with_a_mythril_issue_to_go(self):
        """myth exits 1 when its report holds an issue. On 2026-12-14 the first
        end-to-end run recorded that exit as a failed tool, so the run check failed
        it before any suppression was read: Stage 11 could not pass on a report
        with an issue in it."""
        report = json.loads(mythril_text("probe.json"))
        report["issues"] = report["issues"][:1]
        issue = mythril.parse_report(json.dumps(report))["issues"][0]
        entry = {"tool": gate.MYTHRIL_TOOL, "finding_id": issue["id"], "file": issue["file"],
                 "line_range": str(issue["line"]), "justification": "bounded by the caller's check",
                 "reviewer": "anvil0", "commit": support.COMMIT}
        files = clean_run()
        files[f"mythril/{CLEAN}.json"] = json.dumps(report)
        tolerated = tool(f"mythril {CLEAN}", exit=1, tolerated=True, reason=gate.MYTHRIL_ISSUES_EXIT)
        tools = [tolerated if t["name"] == f"mythril {CLEAN}" else dict(t) for t in CLEAN_TOOLS]
        verdict = self.ratified(files, tools, entry)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["mythril"]["unsuppressed"], 0)
        # The same run with the exit recorded as a failed tool is still NO_GO.
        failed = dict(tolerated, tolerated=False, reason="")
        tools = [failed if t["name"] == f"mythril {CLEAN}" else dict(t) for t in CLEAN_TOOLS]
        verdict = self.ratified(files, tools, entry)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn(f"tool:mythril {CLEAN}", failed_ids(verdict))

    def test_a_file_mythril_could_not_analyze_passes_only_through_a_ratified_exception(self):
        entry = {"tool": "mythril", "finding_id": "analysis-error", "file": MYTH, "kind": "analysis",
                 "justification": "Mythril cannot compile this file alone", "reviewer": "the auditor",
                 "commit": support.COMMIT}
        verdict = self.mythril_run("parse-error.json", exit=0, tools=[tool("z3")],
                                   **{"governance/EXCEPTIONS.json": [entry]})
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertNotIn("mythril.analyzed", failed_ids(verdict))
        self.assertIn("exceptions.ratified", failed_ids(verdict))

    # ---- what the gate judges, and the run itself ----

    def test_the_protocol_sources_come_from_the_intake(self):
        files = self.probes(**smt(SMT, "smtprobe-all.json", "smtprobe-all"))
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}")],
                               **{"engagement.json": support.config(applicability={"source_dirs": ["contracts"]})})
        self.assertIn("build.protocol_sources", failed_ids(verdict))

    def test_a_non_list_source_dirs_is_no_go(self):
        verdict = self.verdict(**{"engagement.json": support.config(applicability={"source_dirs": "src"})})
        self.assertIn("intake.source_dirs", failed_ids(verdict))

    def test_a_run_that_left_the_checkout_dirty_is_no_go(self):
        verdict = self.verdict(run={"tree_clean_after": False})
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("run.tree_clean_after", failed_ids(verdict))

    def test_a_run_on_another_commit_is_no_go(self):
        verdict = self.verdict(run={"commit": "d" * 40})
        self.assertIn("run.commit", failed_ids(verdict))

    def test_a_suppression_in_play_needs_ratification(self):
        files = self.probes(**smt(SMT, "smtprobe-all.json", "smtprobe-all"))
        entry = {"tool": "solc-smtchecker",
                 "finding_id": "CHC: Overflow (resulting value larger than 2**256 - 1)",
                 "file": SMT, "line_range": "19", "justification": "checked arithmetic reverts",
                 "reviewer": "the auditor", "commit": support.COMMIT}
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}")],
                               **{"governance/suppressions.json": [entry]})
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("suppressions.ratified", failed_ids(verdict))
        self.assertNotIn("suppressions.valid", failed_ids(verdict))

    def test_the_suppression_id_is_the_engine_and_the_kind_solc_prints(self):
        """What an auditor writes to suppress one violation, and how far it reaches."""
        out = smtchecker.parse_output(solc_text("smtprobe-all.json"))
        overflow = next(v for v in out["violations"] if v["line"] == 19)
        entry = {"tool": "solc-smtchecker", "finding_id": f"{overflow['engine']}: {overflow['what']}",
                 "file": SMT, "line_range": "19"}
        self.assertEqual(entry["finding_id"], "CHC: Overflow (resulting value larger than 2**256 - 1)")
        self.assertTrue(governance.covers(entry, tool="solc-smtchecker", finding_id=entry["finding_id"],
                                          file=SMT, line_range=str(overflow["line"])))
        self.assertFalse(governance.covers(entry, tool="solc-smtchecker", finding_id=entry["finding_id"],
                                           file=SMT, line_range="15"))

    def test_a_loose_suppression_names_nothing(self):
        files = self.probes(**smt(SMT, "smtprobe-chc-assert.json", "smtprobe-chc-assert"))
        loose = {"tool": "solc-smtchecker", "finding_id": "CHC: Assertion violation happens here.",
                 "file": SMT, "line_range": "19", "justification": "x", "reviewer": "y",
                 "commit": support.COMMIT}
        verdict = self.verdict(files, tools=[tool(f"solc {SMT}")],
                               **{"governance/suppressions.json": [loose]})
        said = self.check(verdict, "smt.violations").detail
        self.assertIn(f"{SMT}:15 CHC: Assertion violation", said)


if __name__ == "__main__":
    unittest.main()
