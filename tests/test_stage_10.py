"""Stage 10: forge's own report decides. Runs and depth come from the campaign
it reports, not from what the runner asked for, and the target comes from
SPEC. Handlers must have gone through, not only been called."""
import json
import unittest
from pathlib import Path

import support
from hacvsp import echidna, solast
from hacvsp.gates import stage_10 as gate
from support import evaluate, failed_ids
from test_gates import forge_json, forge_text

STAGE = 10
RESULTS = "invariant-results.ndjson"
BUILD_INFO = "out/build-info/bi.json"
HANDLERS = "build-info-handlers.json"
FORGE = {"name": "forge", "exit": 0, "seconds": 1.0, "tolerated": False, "reason": ""}


def medusa_text(name: str) -> str:
    """A captured medusa report, as medusa wrote it to stdout."""
    return (MEDUSA / name).read_text()


def echidna_text(name: str) -> str:
    """A captured echidna report or config."""
    return (ECHIDNA / name).read_text()
CAMPAIGN = "InvariantTest.invariant_callsMatchNumber"
ROOT = Path(__file__).resolve().parents[1]
MEDUSA_TOOL = {"name": "medusa", "exit": 0, "seconds": 1.0, "tolerated": False, "reason": ""}
MEDUSA = ROOT / "tests" / "fixtures" / "medusa-1.5.1"
ECHIDNA_TOOL = {"name": "echidna", "exit": 0, "seconds": 1.0, "tolerated": False, "reason": ""}
ECHIDNA = ROOT / "tests" / "fixtures" / "echidna-2.4.0"


def campaigns(name, keep=None, edit=None) -> str:
    """A real capture as text, keeping the suites whose key ends with `keep`.
    `edit` may change each test's record."""
    data = {k: v for k, v in forge_json(name).items() if not keep or k.endswith(keep)}
    assert data, name
    for info in data.values():
        for result in info["test_results"].values():
            if edit is not None:
                edit(result)
    return json.dumps(data) + "\n"


def numbers(result) -> dict:
    return result["kind"]["Invariant"]


def metric(result, suffix) -> str:
    """The key of the handler metric whose contract and function end in `suffix`."""
    return next(k for k in numbers(result)["metrics"] if k.endswith(suffix))


class Stage10(support.FixtureCase):
    def verdict(self, results=None, build_info="build-info-invariant.json",
                engines=("forge",), tools=(FORGE,), run=None, files=None, **engagement):
        """`results` is the content of the forge results file. `build_info` is
        the name of a captured build-info, or None for no build-info. `files`
        holds any other artifact, by name."""
        files = dict(files or {})
        if results is None:
            results = campaigns("results-invariant-100000.json")
        files[RESULTS] = results
        if build_info is not None:
            files[BUILD_INFO] = forge_text(build_info)
        applicability = {} if engines is None else {"fuzz_engines": list(engines)}
        eng, run_id = self.build(STAGE, files, tools=[dict(t) for t in tools], run=run,
                                 **{"engagement.json": support.config(applicability=applicability)},
                                 **engagement)
        return evaluate(eng, STAGE, run_id)

    def text(self, verdict):
        return " ".join(f"{c.id}: {c.detail}" for c in verdict.checks if not c.ok)

    def check(self, verdict, id):
        return next(c for c in verdict.checks if c.id == id)

    # ---- a campaign at the target ----

    def test_a_real_campaign_at_the_target_is_go(self):
        verdict = self.verdict()
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.dry_run, [])
        said = verdict.details[f"campaign:{CAMPAIGN}"]
        self.assertEqual(said, {"runs": 100000, "calls": 50000000, "reverts": 0, "depth": 500.0})
        self.assertEqual(verdict.details["engines"], {"declared": ["forge"], "ran": ["forge"],
                                                      "read": ["forge"]})

    def test_the_target_comes_from_spec(self):
        spec = json.loads((ROOT / "SPEC.json").read_text())
        stage = next(s for s in spec["stages"] if s["order"] == 10)
        forge = next(t for t in stage["software"] if t.get("name") == "Foundry Invariant Engine")
        self.assertEqual(gate.targets(), (forge["config"]["runs"], forge["config"]["depth"]))
        self.assertEqual(gate.targets(), (100000, 500))

    # ---- what forge reports, not what the runner asked for ----

    def test_the_default_campaign_is_a_dry_run(self):
        """256 runs is forge's default. Nothing failed, and it is not evidence
        at the target SPEC sets."""
        verdict = self.verdict(campaigns("results-invariant.json", keep=":InvariantTest"))
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertEqual(verdict.failures, [])
        self.assertEqual(verdict.dry_run, [
            f"the invariant campaign {CAMPAIGN} ran 256 runs at depth 500; "
            "SPEC stage 10 asks for 100000 at 500"])

    def test_a_thousand_runs_is_still_a_dry_run(self):
        verdict = self.verdict(campaigns("results-invariant-1000.json"))
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertEqual(verdict.details[f"campaign:{CAMPAIGN}"]["runs"], 1000)

    def test_fuzz_runs_does_not_set_a_campaign(self):
        """The old runner passed --fuzz-runs 100000 and logged 100000 runs.
        This capture was launched that way. forge reports the 256 it made."""
        captured = forge_json("results-fuzz-runs-100000.json")
        reported = numbers(next(iter(captured.values()))["test_results"]["invariant_callsMatchNumber()"])
        self.assertEqual(reported["runs"], 256)
        self.assertEqual(self.verdict(json.dumps(captured)).decision(), "DRY_RUN")

    def test_a_shallow_campaign_is_a_dry_run(self):
        def shallow(result):
            numbers(result)["calls"] = 100000 * 499
        verdict = self.verdict(campaigns("results-invariant-100000.json", edit=shallow))
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertIn("ran 100000 runs at depth 499;", verdict.dry_run[0])

    def test_one_run_short_of_the_target_is_a_dry_run(self):
        def short(result):
            numbers(result)["runs"], numbers(result)["calls"] = 99999, 99999 * 500
        verdict = self.verdict(campaigns("results-invariant-100000.json", edit=short))
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertIn("ran 99999 runs at depth 500;", verdict.dry_run[0])

    def test_a_broken_invariant_is_no_go_and_names_it(self):
        verdict = self.verdict(campaigns("results-invariant-fail.json"))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("fuzz.forge.tests", failed_ids(verdict))
        self.assertIn(f"{CAMPAIGN}=Failure", self.text(verdict))
        # The other test in that capture made no run. That is said too, and a
        # failure outranks it.
        self.assertTrue(any("InvariantHolds.invariant_true ran 0 runs" in d for d in verdict.dry_run))

    def test_an_invariant_with_nothing_to_fuzz_is_no_go(self):
        verdict = self.verdict(campaigns("results-invariant.json", keep=":InvariantHolds"))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("InvariantHolds.invariant_true=Failure", self.text(verdict))

    def test_unit_tests_alone_are_no_go(self):
        verdict = self.verdict(forge_text("results-pass.json"))
        self.assertIn("fuzz.forge.invariants", failed_ids(verdict))
        self.assertIn("no invariant test among the 4 test(s) forge ran", self.text(verdict))

    def test_a_campaign_with_no_numbers_is_no_go_under_its_own_name(self):
        def silent(result):
            del numbers(result)["runs"]
        verdict = self.verdict(campaigns("results-invariant-100000.json", edit=silent))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn(f"fuzz.forge.campaign:{CAMPAIGN}", failed_ids(verdict))
        self.assertIn("the invariant campaign has no runs count", self.text(verdict))

    def test_a_handler_count_that_is_not_a_count_is_no_go(self):
        def text(result):
            numbers(result)["metrics"][metric(result, "doIncrement")]["calls"] = "many"
        verdict = self.verdict(campaigns("results-invariant-100000.json", edit=text))
        self.assertIn(f"fuzz.forge.campaign:{CAMPAIGN}", failed_ids(verdict))
        self.assertIn("handler 'test/invariant/Invariant.t.sol:Handler.doIncrement' has no calls, "
                      "reverts and discards", self.text(verdict))

    # ---- handlers ----

    def test_a_handler_that_only_reverts_is_no_go(self):
        """Called 42588 times, gone through 0 times."""
        verdict = self.verdict(campaigns("results-two-handlers.json"), HANDLERS)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("fuzz.forge.handlers", failed_ids(verdict))
        self.assertIn("HandlerA.doSetNumber: called 42588 time(s) and never gone through "
                      "(42588 reverted, 0 discarded)", self.text(verdict))

    def test_a_handler_function_forge_never_called_is_no_go(self):
        def uncalled(result):
            metrics = numbers(result)["metrics"]
            key = metric(result, "HandlerA.doIncrement")
            metrics[key.replace("doIncrement", "doNothingElse")] = metrics.pop(key)
        verdict = self.verdict(campaigns("results-two-handlers.json", keep=":TwoHandlers", edit=uncalled),
                               HANDLERS)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("HandlerA declares handler(s) forge never called: ['doIncrement']",
                      self.text(verdict))

    def test_an_unbound_handler_is_named_in_a_warning(self):
        """forge lists only the handlers it is bound to. One that was built and
        never bound is missing from its report, and the build-info shows it."""
        def through(result):
            numbers(result)["metrics"][metric(result, "doSetNumber")]["reverts"] = 0
        verdict = self.verdict(campaigns("results-two-handlers.json", keep=":UnwiredHandler", edit=through),
                               HANDLERS)
        self.assertNotIn("fuzz.forge.handlers", failed_ids(verdict))
        bound = self.check(verdict, "fuzz.forge.handlers_bound")
        self.assertEqual((bound.ok, bound.blocking), (False, False))
        self.assertEqual(bound.detail, "forge called no function of HandlerB "
                         "(test/handlers/Handlers.t.sol). If these are handlers, they are not bound")
        self.assertEqual(verdict.warnings, [f"fuzz.forge.handlers_bound: {bound.detail}"])

    def test_a_bound_handler_raises_no_warning(self):
        self.assertFalse(any(c.id == "fuzz.forge.handlers_bound" for c in self.verdict().checks))

    def test_a_handler_contract_missing_from_the_build_info_is_no_go(self):
        def stranger(result):
            metrics = numbers(result)["metrics"]
            key = metric(result, ":Handler.doIncrement")
            metrics[key.replace(":Handler.", ":HandlerZ.")] = metrics.pop(key)
        verdict = self.verdict(campaigns("results-invariant-100000.json", edit=stranger))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("handler contract HandlerZ (test/invariant/Invariant.t.sol) is not in the "
                      "sealed build-info", self.text(verdict))

    def test_handler_functions_and_where_a_contract_is(self):
        """Synthetic AST nodes in the shapes of the captured build-info."""
        def fn(name, visibility="external", mutability="nonpayable", kind="function"):
            return {"nodeType": "FunctionDefinition", "name": name, "kind": kind,
                    "visibility": visibility, "stateMutability": mutability}
        base = {"nodeType": "ContractDefinition", "name": "BaseHandler",
                "nodes": [fn("doBase", "public"), fn("peek", mutability="view"),
                          fn("helper", "internal"), fn("setUp", "public"), fn("", kind="fallback")]}
        derived = {"nodeType": "ContractDefinition", "name": "Handler",
                   "nodes": [fn("doBase"), fn("doOwn", mutability="payable"), fn("", kind="constructor")],
                   "baseContracts": [{"baseName": {"name": "BaseHandler"}}]}
        other = {"nodeType": "ContractDefinition", "name": "Handler", "nodes": [fn("doOther")]}
        build = solast.Build([{"output": {"sources": {
            "test/BaseHandler.t.sol": {"ast": {"nodes": [base]}},
            "test/Handler.t.sol": {"ast": {"nodes": [derived]}},
            "test/Other.t.sol": {"ast": {"nodes": [other]}}}}}])
        # Inherited functions count, an override is listed once, and a view
        # function, an internal one, a hook and a fallback are not handlers.
        self.assertEqual(solast.handler_functions(derived, build), ["doBase", "doOwn"])
        self.assertEqual(solast.handler_functions(base, build), ["doBase"])
        # Two contracts share the name Handler. Only the file tells them apart.
        self.assertEqual(build.sources("Handler"), ["test/Handler.t.sol", "test/Other.t.sol"])
        self.assertIsNone(build.lookup("Handler"))
        self.assertIs(build.resolve("Handler", "test/Other.t.sol"), other)
        self.assertIsNone(build.resolve("Handler", "test/Nowhere.t.sol"))
        self.assertIs(build.resolve("BaseHandler", "any/path.t.sol"), base)

    # ---- the engines ----

    def test_forge_must_have_run_and_exited_zero(self):
        cases = (((dict(FORGE, name="cast")), "forge did not run in this run"),
                 ((dict(FORGE, exit=1, tolerated=True, reason="crashed")),
                  "forge exited [1] on 1 of 1 call(s)"))
        for tool, said in cases:
            with self.subTest(tool=tool):
                verdict = self.verdict(tools=(tool,))
                self.assertIn("fuzz.forge.ran", failed_ids(verdict))
                self.assertIn(said, self.text(verdict))

    def test_an_intake_built_from_the_template_needs_all_three_reports(self):
        """The template declares forge, echidna and medusa. One engine's
        evidence does not stand for another's."""
        template = json.loads((ROOT / "engagements" / "_template" / "engagement.json").read_text())
        self.assertEqual(template["applicability"]["fuzz_engines"], ["forge", "echidna", "medusa"])
        verdict = self.verdict(engines=template["applicability"]["fuzz_engines"],
                               tools=(FORGE, MEDUSA_TOOL, ECHIDNA_TOOL),
                               files={"medusa-report.txt": medusa_text("pass.txt")})
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertEqual({c.id for c in verdict.checks if not c.ok},
                         {"artifact:echidna-report.txt", "artifact:echidna-config.yaml",
                          "artifact:medusa-config.json"})

    # ---- medusa, from its real reports (tests/fixtures/medusa-1.5.1) ----

    def medusa(self, report="at-target.txt", exit_code=0, engines=("forge", "medusa"),
               config="at-target-config.json", edit_config=None, edit=None):
        """`config` is a captured medusa config. `edit_config` may change it."""
        asked = json.loads(medusa_text(config))
        if edit_config is not None:
            asked = edit_config(asked)
        text = medusa_text(report)
        if edit is not None:
            text = edit(text)
        tool = {"name": "medusa", "exit": exit_code, "seconds": 1.0, "tolerated": False, "reason": ""}
        return self.verdict(engines=engines, tools=(FORGE, tool),
                            files={"medusa-report.txt": text,
                                   "medusa-config.json": json.dumps(asked)})

    def test_a_real_medusa_campaign_at_the_target_is_read(self):
        """5000000 tests in sequences of up to 100 calls, through crytic-compile."""
        verdict = self.medusa()
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["engines"]["read"], ["forge", "medusa"])
        said = verdict.details["medusa"]
        self.assertEqual((said["tests"], said["properties"], said["passed"], said["failed"]),
                         (4, 1, 4, 0))
        self.assertEqual((said["test_limit"], said["targets"], said["platform"]),
                         (5000000, ["EngineProbeSafe"], "crytic-compile"))

    def test_a_medusa_campaign_configured_below_spec_is_a_dry_run(self):
        """pass.txt ran the 20000 tests its config asked for, and says so."""
        def short(config):
            return dict(config, fuzzing=dict(config["fuzzing"], testLimit=20000))
        verdict = self.medusa("pass.txt", edit_config=short)
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertEqual(verdict.failures, [])
        self.assertEqual(verdict.dry_run, ["medusa was configured for 20000 test(s); SPEC stage 10 "
                                           "asks for at least 5000000"])

    def test_a_medusa_config_with_an_unsupported_platform_is_no_go(self):
        def foundry(config):
            return dict(config, compilation=dict(config["compilation"], platform="foundry"))
        verdict = self.medusa(edit_config=foundry)
        self.assertIn("fuzz.medusa.platform", failed_ids(verdict))
        self.assertIn("medusa 1.5.1 compiles through solc and crytic-compile, not 'foundry'",
                      self.text(verdict))

    def test_the_report_must_name_only_targets(self):
        verdict = self.medusa("fail.txt", exit_code=7)
        self.assertIn("fuzz.medusa.targets", failed_ids(verdict))
        self.assertIn("the report names contract(s) that are not targets in medusa-config.json: "
                      "['EngineProbe']", self.text(verdict))

    def test_a_medusa_config_with_no_limit_or_no_target_is_no_go(self):
        base = json.loads(medusa_text("at-target-config.json"))
        cases = (({k: v for k, v in base["fuzzing"].items() if k != "testLimit"},
                  "fuzzing.testLimit is None, not a positive count"),
                 (dict(base["fuzzing"], targetContracts=[]),
                  "fuzzing.targetContracts is not a list of contract names"))
        for fuzzing, said in cases:
            with self.subTest(said=said):
                verdict = self.medusa(edit_config=lambda config, fuzzing=fuzzing: dict(config, fuzzing=fuzzing))
                self.assertIn("fuzz.medusa.config", failed_ids(verdict))
                self.assertIn(said, self.text(verdict))

    def test_spec_gives_each_engine_its_least_number_of_tests(self):
        spec = json.loads((ROOT / "SPEC.json").read_text())
        stage = next(s for s in spec["stages"] if s["order"] == 10)
        for engine, named in (("echidna", "Echidna"), ("medusa", "Medusa")):
            entry = next(t for t in stage["software"] if t["name"] == named)
            self.assertEqual(gate.minimum_limit(engine), entry["config"]["testLimit"])
        self.assertEqual((gate.minimum_limit("echidna"), gate.minimum_limit("medusa")),
                         (5000000, 5000000))

    def test_a_failed_medusa_test_is_no_go_and_names_it(self):
        """The report has four [FAILED] lines: two from shrinking during the
        run and two in the final block. Two tests failed."""
        verdict = self.medusa("fail.txt", exit_code=7)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("fuzz.medusa.none_failed", failed_ids(verdict))
        self.assertIn("2 medusa test(s) failed", self.text(verdict))
        self.assertIn("Property Test: EngineProbe.property_flagIsNeverSeven()", self.text(verdict))
        self.assertIn("Assertion Test: EngineProbe.trip(uint256)", self.text(verdict))
        self.assertNotIn("fuzz.medusa.verdicts", failed_ids(verdict))
        self.assertNotIn("fuzz.medusa.summary", failed_ids(verdict))

    def test_a_medusa_campaign_stopped_by_its_clock_is_a_dry_run(self):
        verdict = self.medusa("timeout.txt")
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertEqual(verdict.failures, [])
        self.assertIn('medusa stopped before reaching its test limit', verdict.dry_run[0])

    def test_a_medusa_campaign_with_no_property_is_no_go(self):
        """A constant getter called 350104 times: medusa prints 1 test passed
        and exits 0."""
        verdict = self.medusa("nothing-to-test.txt")
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("fuzz.medusa.property", failed_ids(verdict))
        self.assertIn("no property test among the 1 test(s) medusa ran", self.text(verdict))

    def test_the_medusa_config_the_scaffold_used_to_ship_cannot_run(self):
        """config-as-shipped.json: platform foundry, no targets."""
        for report, said in (("as-shipped.txt", "error Failed to compile target"),
                             ("no-targets.txt", "error Failed to initialize the test chain")):
            with self.subTest(report=report):
                verdict = self.medusa(report, exit_code=6, config="config-as-shipped.json")
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertIn("fuzz.medusa.ran", failed_ids(verdict))
                self.assertIn("fuzz.medusa.no_error", failed_ids(verdict))
                self.assertIn(said, self.text(verdict))

    def test_a_medusa_report_in_a_shape_this_reader_does_not_know_is_no_go(self):
        def skipped(text):
            return text + "\x1b[0m⇾ [SKIPPED] Property Test: EngineProbe.property_a()\n"
        verdict = self.medusa(edit=skipped)
        self.assertIn("fuzz.medusa.report", failed_ids(verdict))
        self.assertIn("is about a test in a shape this reader does not know: [SKIPPED] Property "
                      "Test: EngineProbe.property_a()", self.text(verdict))

    def test_a_status_in_brackets_this_reader_does_not_know_is_no_go(self):
        """A status this version does not have. If it is about a test, the test
        rule refuses it; if not, this rule does. Neither is skipped."""
        not_about_a_test = self.medusa(edit=lambda text: text + "⇾ [ERROR] worker crashed\n")
        self.assertIn("fuzz.medusa.report", failed_ids(not_about_a_test))
        self.assertIn("starts with a status in brackets this reader does not know: [ERROR] worker "
                      "crashed", self.text(not_about_a_test))
        about_a_test = self.medusa(edit=lambda text: text.replace(
            "⇾ [NOT STARTED] Property Test:", "⇾ [SKIPPED] Property Test:", 1))
        self.assertIn("is about a test in a shape this reader does not know: [SKIPPED] Property "
                      "Test:", self.text(about_a_test))

    def test_a_failed_line_that_is_not_about_a_test_is_no_go(self):
        verdict = self.medusa(edit=lambda text: text + "⇾ [FAILED] something new\n")
        self.assertIn("fuzz.medusa.none_failed", failed_ids(verdict))
        self.assertIn("[FAILED] lines that are not about a test: [FAILED] something new",
                      self.text(verdict))

    def test_every_announced_medusa_test_needs_exactly_one_verdict(self):
        def drop(text):
            return text.replace("⇾ [PASSED] Assertion Test: EngineProbeSafe.total()", "")
        verdict = self.medusa(edit=drop)
        self.assertIn("fuzz.medusa.verdicts", failed_ids(verdict))
        self.assertIn("1 test(s) medusa announced have no verdict, for example "
                      "['Assertion Test: EngineProbeSafe.total()']", self.text(verdict))
        self.assertIn("the summary line counts (4, 0) (passed, failed); the final verdicts "
                      "count (3, 0)", self.text(verdict))
        twice = self.medusa(edit=lambda text: text + "⇾ [PASSED] Assertion Test: EngineProbeSafe.total()\n")
        self.assertIn("1 test(s) have more than one verdict", self.text(twice))

    def test_a_summary_that_disagrees_with_the_verdicts_is_no_go(self):
        def miscount(text):
            return text.replace("Test summary: 4 test(s) passed, 0 test(s) failed",
                                "Test summary: 9 test(s) passed, 0 test(s) failed")
        verdict = self.medusa(edit=miscount)
        self.assertIn("fuzz.medusa.summary", failed_ids(verdict))

    def test_an_empty_or_unfinished_medusa_report_is_no_go(self):
        empty = self.verdict(engines=("forge", "medusa"),
                             tools=(FORGE, MEDUSA_TOOL), files={"medusa-report.txt": " \x1b[0m "})
        self.assertIn("fuzz.medusa.report", failed_ids(empty))
        self.assertIn("medusa-report.txt is empty: medusa wrote nothing", self.text(empty))
        unfinished = self.medusa(edit=lambda text: "\n".join(
            line for line in text.splitlines() if "Fuzzer stopped" not in line))
        self.assertIn("fuzz.medusa.stopped", failed_ids(unfinished))

    def test_medusa_must_have_run_and_exited_zero(self):
        verdict = self.medusa(exit_code=7)
        self.assertIn("fuzz.medusa.ran", failed_ids(verdict))
        self.assertIn("medusa exited [7] on 1 of 1 call(s)", self.text(verdict))
        missing = self.verdict(engines=("forge", "medusa"), tools=(FORGE,),
                               files={"medusa-report.txt": medusa_text("pass.txt")})
        self.assertIn("medusa did not run in this run", self.text(missing))

    # ---- echidna, from its real reports (tests/fixtures/echidna-2.4.0) ----

    def echidna(self, report="scaffold-config.txt", config=None, exit_code=0, edit=None):
        """`config` None is the scaffold's config as it ships."""
        asked = ((ROOT / "templates" / "workstation" / "fuzz" / "echidna.yaml").read_text()
                 if config is None else echidna_text(config))
        text = echidna_text(report)
        if edit is not None:
            text = edit(text)
        return self.verdict(engines=("forge", "echidna"), tools=(FORGE, dict(ECHIDNA_TOOL, exit=exit_code)),
                            files={"echidna-report.txt": text,
                                   "echidna-config.yaml": asked})

    def test_a_real_echidna_campaign_at_spec_least_number_of_tests_is_read(self):
        """The scaffold's config as it ships: 5000000 tests."""
        verdict = self.echidna()
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["echidna"], {
            "tests": 1, "held": 1, "failed": 0, "ran": 5000000, "test_limit": 5000000,
            "test_mode": "property", "success_as_written": True})
        reached = next(c for c in verdict.checks if c.id == "fuzz.echidna.assertions_reached")
        self.assertEqual((reached.ok, reached.blocking), (False, False))
        self.assertIn("1 assertion(s) were never reached: assertion at file: "
                      "../../src/EngineProbe.sol starting at line: 33", reached.detail)

    def test_an_echidna_campaign_configured_below_spec_is_a_dry_run(self):
        """property-holds.txt ran the 1000000 tests its config asked for."""
        verdict = self.echidna("property-holds.txt", "property-config.yaml")
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertEqual(verdict.failures, [])
        self.assertEqual(verdict.dry_run, ["echidna was configured for 1000000 test(s); SPEC "
                                           "stage 10 asks for at least 5000000"])

    def test_the_echidna_config_a_client_gets_is_one_the_gate_accepts(self):
        """The scaffold's config as it ships, run by the real echidna 2.4.0 on
        the contract medusa fuzzes: one property function, two engines."""
        scaffold = (ROOT / "templates" / "workstation" / "fuzz" / "echidna.yaml").read_text()
        self.assertEqual(echidna.parse_config(scaffold)["testMode"], "property")
        verdict = self.verdict(engines=("forge", "echidna"), tools=(FORGE, ECHIDNA_TOOL),
                               files={"echidna-report.txt": echidna_text("scaffold-config.txt"),
                                      "echidna-config.yaml": scaffold})
        self.assertEqual(verdict.decision(), "GO", verdict.failures)

    def test_a_falsified_property_is_no_go_and_is_named_from_the_log(self):
        """echidna's JSON says `success: true` in this capture. The property is
        "shrinking" with a reason and a call sequence, and it is named in exactly
        one log line."""
        verdict = self.echidna("property-breaks.txt", "property-config.yaml", exit_code=1)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("fuzz.echidna.none_failed", failed_ids(verdict))
        self.assertIn("echidna_flagIsNeverSeven (ReturnFalse, first call setFlag(7))",
                      self.text(verdict))
        self.assertNotIn("fuzz.echidna.counts_agree", failed_ids(verdict))
        self.assertIs(verdict.details["echidna"]["success_as_written"], True)

    def test_an_echidna_campaign_stopped_by_its_clock_is_a_dry_run(self):
        """exit 0 and `success: true`, after 295300 of 100000000 tests."""
        verdict = self.echidna("property-stopped-by-clock.txt", "property-stopped-config.yaml")
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertEqual(verdict.failures, [])
        self.assertEqual(verdict.dry_run,
                         ["echidna stopped at 295300 of its 100000000 test(s) (time limit)"])

    def test_echidna_in_assertion_mode_is_no_go(self):
        """The scaffold's config as it ships. Five tests, each named "name":
        the compiler's inserted checks."""
        verdict = self.echidna("assertion-as-shipped.txt", "assertion-config.yaml")
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("fuzz.echidna.property_mode", failed_ids(verdict))
        self.assertIn("echidna ran in 'assertion' mode", self.text(verdict))
        self.assertNotIn("fuzz.echidna.none_failed", failed_ids(verdict))

    def test_an_echidna_run_with_no_test_wrote_no_report(self):
        verdict = self.echidna("no-tests.txt", exit_code=1)
        self.assertIn("fuzz.echidna.report", failed_ids(verdict))
        self.assertIn("echidna-report.txt holds no JSON: echidna wrote no report",
                      self.text(verdict))

    def test_the_log_line_and_the_json_are_two_accounts_and_must_agree(self):
        def miscount(text):
            return text.replace("tests: 1/2, fuzzing: 1000000/1000000",
                                "tests: 0/2, fuzzing: 1000000/1000000")
        verdict = self.echidna("property-breaks.txt", "property-config.yaml", exit_code=1,
                               edit=miscount)
        self.assertIn("fuzz.echidna.counts_agree", failed_ids(verdict))
        self.assertIn("the last status line counts (0, 2, 1000000, 1000000) (failed, tests, ran, "
                      "limit); the JSON holds 1 failed of 2", self.text(verdict))
        no_status = self.echidna(edit=lambda text: "\n".join(
            line for line in text.splitlines() if "[status]" not in line))
        self.assertIn("the last status line counts None", self.text(no_status))

    def test_the_config_must_say_the_limit_the_report_ran(self):
        verdict = self.echidna(config="property-stopped-config.yaml")
        self.assertIn("fuzz.echidna.config_agrees", failed_ids(verdict))
        self.assertIn("the report ran against a test limit of 5000000; the config says 100000000",
                      self.text(verdict))

    def test_a_config_with_no_mode_or_limit_is_no_go(self):
        without_mode = "\n".join(line for line in echidna_text("property-config.yaml").splitlines()
                                 if not line.startswith("testMode:"))
        verdict = self.verdict(engines=("forge", "echidna"), tools=(FORGE, ECHIDNA_TOOL),
                               files={"echidna-report.txt": echidna_text("property-holds.txt"),
                                      "echidna-config.yaml": without_mode})
        self.assertIn("fuzz.echidna.config", failed_ids(verdict))
        self.assertIn("echidna-config.yaml: no ['testMode']", self.text(verdict))

    def test_a_test_status_this_reader_has_not_captured_is_no_go(self):
        def verified(text):
            return text.replace('"status":"fuzzing"', '"status":"verified"', 1)
        verdict = self.echidna(edit=verified)
        self.assertIn("fuzz.echidna.report", failed_ids(verdict))
        self.assertIn("a test ended in a shape this reader does not know: status 'verified'",
                      self.text(verdict))

    def test_a_log_that_starts_without_a_timestamp_is_no_go(self):
        """A line with no timestamp continues the message before it. There is
        no message before the first line."""
        verdict = self.echidna(edit=lambda text: "no timestamp here\n" + text)
        self.assertIn("fuzz.echidna.report", failed_ids(verdict))
        self.assertIn("line 1 is in a shape this reader does not know: no timestamp here",
                      self.text(verdict))

    def test_text_after_the_json_that_is_not_a_warning_is_no_go(self):
        verdict = self.echidna(edit=lambda text: text + "\nnot a warning\n")
        self.assertIn("fuzz.echidna.report", failed_ids(verdict))
        self.assertIn("is after the JSON and is not a WARNING: not a warning", self.text(verdict))

    def test_echidna_must_have_run_and_exited_zero(self):
        verdict = self.echidna(exit_code=1)
        self.assertIn("fuzz.echidna.ran", failed_ids(verdict))
        self.assertIn("echidna exited [1] on 1 of 1 call(s)", self.text(verdict))
        missing = self.verdict(engines=("forge", "echidna"), tools=(FORGE,),
                               files={"echidna-report.txt": echidna_text("property-holds.txt"),
                                      "echidna-config.yaml": echidna_text("property-config.yaml")})
        self.assertIn("echidna did not run in this run", self.text(missing))

    def test_an_engine_that_ran_without_being_declared_is_no_go(self):
        """Otherwise what it found would sit in the run unjudged."""
        echidna = {"name": "echidna", "exit": 1, "seconds": 1.0, "tolerated": True,
                   "reason": "found a counterexample"}
        verdict = self.verdict(tools=(FORGE, echidna))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("intake.fuzz_engines_ran_are_declared", failed_ids(verdict))
        self.assertIn("['echidna'] ran but the intake does not declare it", self.text(verdict))

    def test_nothing_declared_or_an_unknown_engine_is_no_go(self):
        none = self.verdict(engines=())
        self.assertIn("intake.fuzz_engines_declared", failed_ids(none))
        self.assertIn("no fuzzing engine is declared", self.text(none))
        absent = self.verdict(engines=None)
        self.assertIn("intake.fuzz_engines", failed_ids(absent))
        unknown = self.verdict(engines=("forge", "harness"))
        self.assertIn("unknown fuzzing engines: ['harness']", self.text(unknown))

    # ---- the run itself ----

    def test_build_info_that_holds_no_ast_is_no_go_and_says_why(self):
        """Without --build-info forge still writes a file into out/build-info/."""
        verdict = self.verdict(build_info="build-info-stub.json")
        self.assertIn("fuzz.forge.build_info", failed_ids(verdict))
        self.assertIn(f"{BUILD_INFO} holds no AST: no output.sources", self.text(verdict))
        self.assertIn("without --build-info", self.text(verdict))

    def test_a_run_that_left_the_checkout_dirty_is_no_go(self):
        verdict = self.verdict(run={"tree_clean_after": False})
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("run.tree_clean_after", failed_ids(verdict))


class RunnerAsksForTheCampaignSpecNames(unittest.TestCase):
    """The owner, 2026-12-14: "Stage 10 still doesn't set FOUNDRY_INVARIANT_RUNS".
    Captured with forge 1.9.0 that day, on an invariant that holds: a campaign's run
    count is the `invariant.runs` config key of foundry.toml (256 there); the runner's
    `--fuzz-runs 1000` left it at 256 runs; `--invariant-runs` is not an argument;
    `FOUNDRY_INVARIANT_RUNS=1000` gave 1000 runs, and `FOUNDRY_INVARIANT_DEPTH=70`
    gave 70 calls a run. The gate reads the runs forge reports, so before this the
    stage could only ever be a dry run."""

    def setUp(self):
        text = (Path(__file__).resolve().parents[1] / "stages" / "10-stateful-fuzzing" / "run.sh").read_text()
        self.runner = text
        # The commands, without the comments: a comment names the flag that failed.
        self.commands = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))

    def test_the_campaign_is_asked_for_through_the_variables_forge_reads(self):
        self.assertIn('env FOUNDRY_INVARIANT_RUNS="$INV_RUNS" FOUNDRY_INVARIANT_DEPTH="$INV_DEPTH"', self.commands)
        self.assertNotIn("--fuzz-runs", self.commands)

    def test_the_runs_and_depth_are_specs_read_by_the_gates_own_reader(self):
        self.assertIn("from hacvsp.gates import stage_10; print(*stage_10.targets())", self.runner)
        self.assertIn('INV_RUNS="${HACVSP_INV_RUNS:-$SPEC_RUNS}"', self.runner)
        self.assertIn('INV_DEPTH="${HACVSP_INV_DEPTH:-$SPEC_DEPTH}"', self.runner)
        for literal in ("100000", ":-500}", ":-256}"):
            self.assertNotIn(literal, self.runner)

    def test_the_client_s_foundry_toml_is_not_written(self):
        self.assertNotIn("sed -i", self.runner)
        self.assertNotIn("> foundry.toml", self.runner)

    def test_the_scaffold_no_longer_teaches_the_flag_that_does_nothing(self):
        root = Path(__file__).resolve().parents[1] / "templates" / "workstation"
        for rel in ("foundry.toml", "test/invariant/InvariantTest.t.sol"):
            with self.subTest(file=rel):
                text = (root / rel).read_text()
                self.assertNotIn("--fuzz-runs", text)


if __name__ == "__main__":
    unittest.main()
