"""Stage 9: the gate classes each mutant from what forge reported, and reads
no class a runner wrote. A compile error and a timeout are never a kill. The
rate is over the core contracts, whose files come from the build-info."""
import copy
import json
import os
import re
import unittest
from unittest import mock

import support
from hacvsp import main as cli
from hacvsp.gates import stage_09 as gate
from support import COMMIT, evaluate, failed_ids
from test_gates import FIXTURES, KILLER, forge_text, mutation

STAGE = 9
BASELINE = "baseline-results.ndjson"
CORPUS = "mutants.ndjson"
RESULTS = "mutant-results.ndjson"
BUILD_INFO = "out/build-info/bi.json"
EXCEPTIONS = "governance/EXCEPTIONS.json"
CORE_FILE = "src/Counter.sol"
OTHER_FILE = "src/Other.sol"


def rows(killed=0, compile_errors=0, timed_out=0, survivors=0, file=CORE_FILE):
    """(corpus, results) as lists a test can change, in the order killed,
    compile errors, timeouts, survivors."""
    corpus, results = mutation(killed=killed, compile_errors=compile_errors,
                               timed_out=timed_out, survivors=survivors, file=file)
    parse = lambda text: [json.loads(line) for line in text.splitlines()]  # noqa: E731
    return parse(corpus), parse(results)


def ndjson(items) -> str:
    return "".join(json.dumps(item) + "\n" for item in items)


def triage(mutant, file=None, **changes):
    """An exception entry for one mutant."""
    return {"tool": "gambit", "finding_id": gate.stable_id(mutant), "file": file or mutant["file"],
            "justification": "equivalent: both branches return the same value",
            "reviewer": "the auditor", "commit": COMMIT, "line_range": "1-2", "kind": "mutation",
            **changes}


def change(records, index, **facts):
    """One record of a copy of `records`, with other facts from forge."""
    out = copy.deepcopy(records)
    out[index].update(facts)
    return out


class Stage9(support.FixtureCase):
    def verdict(self, corpus=None, results=None, baseline=None, build_info="build-info.json",
                core=("Counter",), limit=0, run=None, params=None, **engagement):
        files = dict(FIXTURES[STAGE]["run"])
        if corpus is not None:
            files[CORPUS] = ndjson(corpus)
        if results is not None:
            files[RESULTS] = ndjson(results)
        if baseline is not None:
            files[BASELINE] = baseline
        if build_info is None:
            del files[BUILD_INFO]
        else:
            files[BUILD_INFO] = forge_text(build_info) if isinstance(build_info, str) else build_info
        config = support.config(**({"applicability": {"core_contracts": list(core)}}
                                   if core is not None else {}))
        eng, run_id = self.build(STAGE, files,
                                 params={"mutation_limit": limit} if params is None else params,
                                 run=run,
                                 **{"engagement.json": config}, **engagement)
        return evaluate(eng, STAGE, run_id)

    def text(self, verdict):
        return " ".join(f"{c.id}: {c.detail}" for c in verdict.checks if not c.ok)

    # ---- what a whole, healthy run says ----

    def test_a_whole_run_is_go_and_says_what_it_counted(self):
        verdict = self.verdict()
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        counted = verdict.details["mutation"]
        self.assertEqual((counted["total"], counted["killed"], counted["survived"]),
                         (100, 95, 0))
        self.assertEqual((counted["compile_error"], counted["timed_out"]), (5, 0))
        self.assertEqual(counted["core_files"], [CORE_FILE])
        self.assertEqual(counted["core_kill_rate_pct"], 100.0)
        self.assertEqual(len(counted["not_runnable"]), 5)
        self.assertTrue(all(m["class"] == "compile_error" for m in counted["not_runnable"]))

    def test_an_id_is_a_digest_of_the_mutant_not_of_its_position(self):
        corpus, _ = rows(killed=3)
        ids = {gate.stable_id(m) for m in corpus}
        self.assertEqual(len(ids), 3)
        self.assertEqual(ids, {gate.stable_id(m) for m in reversed(corpus)})
        moved = dict(corpus[0], loc="9:9")
        self.assertNotEqual(gate.stable_id(moved), gate.stable_id(corpus[0]))
        self.assertEqual(len(gate.stable_id(corpus[0])), 16)

    # ---- the rate is over the core contracts ----

    def test_the_rate_is_over_the_core_contracts_and_not_the_whole_corpus(self):
        """1000 easy kills outside the core cannot carry 2 survivors inside it."""
        core_corpus, core_results = rows(killed=8, survivors=2)
        other_corpus, other_results = rows(killed=1000, file=OTHER_FILE)
        verdict = self.verdict(core_corpus + other_corpus, core_results + other_results)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("mutation.core_rate", failed_ids(verdict))
        self.assertEqual(verdict.details["mutation"]["core_kill_rate_pct"], 80.0)
        self.assertGreater(verdict.details["mutation"]["kill_rate_pct_all"], 99.0)
        self.assertIn("80.0% of 10 runnable mutant(s)", self.text(verdict))

    def test_a_core_contract_is_placed_by_the_build_not_by_its_name_in_the_path(self):
        """The old runner guessed a mutant's contract by looking for the
        contract's name in the file's path. A library whose name is in no path
        is found, and a name that is merely a substring of a path is not."""
        corpus, results = rows(killed=3)
        placed = self.verdict(corpus, results, core=("MathLib",))
        self.assertEqual(placed.decision(), "GO", placed.failures)
        self.assertEqual(placed.details["mutation"]["core_files"], [CORE_FILE])
        guessed = self.verdict(corpus, results, core=("Count",))
        self.assertEqual(guessed.decision(), "NO_GO")
        self.assertIn("Count is not a contract in the sealed build-info", self.text(guessed))

    def test_a_core_contract_defined_in_two_files_is_refused(self):
        build = json.loads(forge_text("build-info.json"))
        twin = copy.deepcopy(build["output"]["sources"][CORE_FILE])
        twin["ast"]["nodes"] = [n for n in twin["ast"]["nodes"] if n.get("name") == "Counter"]
        build["output"]["sources"]["src/Twin.sol"] = twin
        corpus, results = rows(killed=3)
        verdict = self.verdict(corpus, results, build_info=build)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("Counter is defined in more than one file: src/Counter.sol, src/Twin.sol",
                      self.text(verdict))

    def test_every_core_contract_must_have_a_runnable_mutant(self):
        """A file the mutation tool failed on is skipped without a word by the
        old runner. A core contract in it then has no mutant at all."""
        corpus, results = rows(killed=3)
        verdict = self.verdict(corpus, results, core=("Counter", "FailingTest"))
        self.assertIn("mutation.core_has_mutants", failed_ids(verdict))
        self.assertIn("core contract(s) with no runnable mutant in the corpus: ['FailingTest']",
                      self.text(verdict))

    def test_no_core_contract_named_is_no_go(self):
        corpus, results = rows(killed=3)
        for core, check in ((), "intake.core_contracts_declared"), (None, "intake.core_contracts"):
            with self.subTest(core=core):
                verdict = self.verdict(corpus, results, core=core)
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertIn(check, failed_ids(verdict))

    # ---- a compile error and a timeout are never a kill ----

    def test_a_compile_error_is_not_a_kill(self):
        """forge's own mutator scored this project 6 killed of 77. Counting the
        mutants that do not compile as kills turns 7.8% into 100%."""
        corpus, results = rows(killed=6, compile_errors=71)
        verdict = self.verdict(corpus, results)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertNotIn("mutation.core_rate", failed_ids(verdict))
        self.assertIn("mutation.core_not_runnable_capped", failed_ids(verdict))
        self.assertIn("71 of 77 core mutant(s) (92.2%) did not compile or timed out",
                      self.text(verdict))
        self.assertEqual(verdict.details["mutation"]["killed"], 6)

    def test_a_mutant_that_timed_out_is_not_a_kill(self):
        corpus, results = rows(killed=3, timed_out=1)
        verdict = self.verdict(corpus, results)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertEqual(verdict.details["mutation"]["killed"], 3)
        self.assertIn("mutation.triaged", failed_ids(verdict))
        core_corpus, core_results = rows(killed=3)
        other_corpus, other_results = rows(timed_out=1, file=OTHER_FILE)
        outside = self.verdict(core_corpus + other_corpus, core_results + other_results)
        self.assertEqual(outside.decision(), "GO", outside.failures)
        self.assertEqual(outside.details["mutation"]["not_runnable"][0]["class"], "timed_out")

    def test_the_share_that_never_ran_is_capped_and_said_on_a_pass(self):
        over = self.verdict(*rows(killed=50, compile_errors=51))
        self.assertIn("mutation.core_not_runnable_capped", failed_ids(over))
        self.assertIn("51 of 101 core mutant(s) (50.5%) did not compile", self.text(over))
        half = self.verdict(*rows(killed=50, compile_errors=50))
        self.assertEqual(half.decision(), "GO", half.failures)
        said = next(c for c in half.checks if c.id == "mutation.core_not_runnable_capped")
        self.assertEqual(said.detail, "50 of 100 core mutant(s) (50.0%) did not compile or timed out")

    # ---- what forge reported decides the class ----

    def test_a_run_in_which_nothing_ran_is_not_a_survivor(self):
        """forge exits 0 and prints {} when no test matches."""
        corpus, results = rows(killed=1, survivors=1)
        nothing = {"passed": 0, "failing": [], "exit": 0, "timed_out": False, "error_kind": ""}
        verdict = self.verdict(corpus, change(results, 1, **nothing))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("mutation.classified", failed_ids(verdict))
        mutant = gate.stable_id(results[1])
        self.assertIn(f"{mutant} ({CORE_FILE}) reports 0 of 4 test(s) passing, none failing, "
                      "and exit 0", self.text(verdict))

    def test_a_kill_needs_a_failing_test_that_passes_on_the_unmutated_tree(self):
        corpus, results = rows(killed=1)
        self.assertIn("reports no failing test and forge exited 1",
                      self.text(self.verdict(corpus, change(results, 0, failing=[]))))
        forged = "test/Counter.t.sol:CounterTest.test_neverWrote"
        self.assertIn("is failed only by tests that do not pass on the unmutated tree: " + forged,
                      self.text(self.verdict(corpus, change(results, 0, failing=[forged]))))
        self.assertIn("lists failing tests but forge exited 0",
                      self.text(self.verdict(corpus, change(results, 0, exit=0))))

    def test_a_failing_setup_is_a_kill_only_of_a_contract_that_has_tests(self):
        corpus, results = rows(killed=1)
        setup = KILLER.rpartition(".")[0] + ".setUp"
        killed = self.verdict(corpus, change(results, 0, passed=0, failing=[setup]))
        self.assertEqual(killed.decision(), "GO", killed.failures)
        stranger = "test/Counter.t.sol:NoTestsHere.setUp"
        self.assertIn("do not pass on the unmutated tree: " + stranger,
                      self.text(self.verdict(corpus, change(results, 0, passed=0, failing=[stranger]))))

    def test_a_survivor_must_report_every_baseline_test_passing(self):
        """A test that was skipped or never ran on the mutant makes the record
        one the gate cannot class."""
        corpus, results = rows(killed=1, survivors=1)
        verdict = self.verdict(corpus, change(results, 1, passed=3))
        self.assertIn(f"{gate.stable_id(results[1])} ({CORE_FILE}) reports 3 of 4 test(s) passing",
                      self.text(verdict))
        self.assertIn("reports no failing test and forge exited 1",
                      self.text(self.verdict(corpus, change(results, 1, passed=4, exit=1))))

    def test_a_crash_is_neither_a_kill_nor_a_compile_error(self):
        corpus, results = rows(killed=1)
        crashed = change(results, 0, passed=0, failing=[], error_kind="forge panicked")
        self.assertIn("forge failed with 'forge panicked', which is neither a kill nor a compile error",
                      self.text(self.verdict(corpus, crashed)))
        mismatched = change(results, 0, passed=0, failing=[], error_kind="compile", exit=0)
        self.assertIn("is marked a compile error but forge reported results or exited 0",
                      self.text(self.verdict(corpus, mismatched)))

    def test_a_record_that_is_not_something_forge_reports_is_no_go(self):
        corpus, results = rows(killed=1)
        for facts, said in (({"passed": -1}, "passed is -1, not a count"),
                            ({"passed": True}, "passed is True, not a count"),
                            ({"failing": "test_a"}, "failing is not a list of distinct test names"),
                            ({"failing": [KILLER, KILLER]}, "failing is not a list of distinct"),
                            ({"timed_out": "no"}, "timed_out is 'no', not true or false"),
                            ({"exit": None}, "exit is missing and the run did not time out"),
                            ({"error_kind": None}, "error_kind is None, not a string")):
            with self.subTest(facts=facts):
                verdict = self.verdict(corpus, change(results, 0, **facts))
                self.assertIn("mutation.facts", failed_ids(verdict))
                self.assertIn(said, self.text(verdict))
        no_facts = copy.deepcopy(results)
        del no_facts[0]["passed"]
        self.assertIn(f"{RESULTS} record 1 has no ['passed']",
                      self.text(self.verdict(corpus, no_facts)))

    def test_a_baseline_that_does_not_pass_makes_the_run_meaningless(self):
        corpus, results = rows(killed=3)
        verdict = self.verdict(corpus, results, baseline=forge_text("results-mixed.json"))
        self.assertIn("mutation.baseline", failed_ids(verdict))
        self.assertIn("FailingTest.test_Fails=Failure; SkipTest.test_SkipsOnPurpose=Skipped",
                      self.text(verdict))

    # ---- the records must be the corpus ----

    def test_every_mutant_has_exactly_one_record_and_no_record_is_invented(self):
        corpus, results = rows(killed=3)
        dropped = self.verdict(corpus, results[:2])
        self.assertIn("1 mutant(s) the tool generated have no record", self.text(dropped))
        self.assertIn(f"{gate.stable_id(corpus[2])}", self.text(dropped))
        invented = copy.deepcopy(results) + [dict(results[0], loc="7:7")]
        self.assertIn("1 record(s) match no mutant of the corpus",
                      self.text(self.verdict(corpus, invented)))
        twice = self.verdict(corpus, results + [results[0]])
        self.assertIn("1 mutant(s) have more than one record", self.text(twice))
        listed_twice = self.verdict(corpus + [corpus[0]], results)
        self.assertIn(f"{CORPUS} lists 1 mutant(s) more than once", self.text(listed_twice))

    def test_the_runner_does_not_name_a_mutant(self):
        corpus, results = rows(killed=3)
        renamed = change(results, 0, id="mutant-12")
        self.assertIn("mutation.ids_stable", failed_ids(self.verdict(corpus, renamed)))
        self.assertIn("['mutant-12']", self.text(self.verdict(corpus, renamed)))

    def test_a_mutant_with_no_location_is_no_go(self):
        corpus, results = rows(killed=3)
        nowhere = copy.deepcopy(corpus)
        nowhere[1]["loc"] = " "
        self.assertIn(f"{CORPUS} record 2: a mutant needs ['loc']",
                      self.text(self.verdict(nowhere, results)))

    # ---- triage ----

    def test_a_survivor_needs_an_exception_entry_naming_its_id_and_its_file(self):
        corpus, results = rows(killed=3, survivors=2)
        wrong_file = triage(results[3], file=OTHER_FILE)
        verdict = self.verdict(corpus, results, **{EXCEPTIONS: [wrong_file]})
        self.assertIn("mutation.triaged", failed_ids(verdict))
        self.assertIn(f"2 surviving or timed-out core mutant(s) have no exception entry",
                      self.text(verdict))
        self.assertIn(gate.stable_id(results[3]), self.text(verdict))
        both = [triage(results[3]), triage(results[4])]
        triaged = self.verdict(corpus, results, **{EXCEPTIONS: both})
        self.assertNotIn("mutation.triaged", failed_ids(triaged))
        # The entries exist. Nothing can verify a ratification of them yet.
        self.assertIn("exceptions.ratified", failed_ids(triaged))
        self.assertEqual(triaged.decision(), "NO_GO")

    def test_an_entry_that_names_a_mutant_no_longer_surviving_is_a_warning(self):
        corpus, results = rows(killed=3)
        verdict = self.verdict(corpus, results, **{EXCEPTIONS: [triage(dict(results[0], loc="1:1"))]})
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertTrue(any("no longer need one" in w for w in verdict.warnings), verdict.warnings)

    def test_an_entry_for_another_commit_is_no_go(self):
        corpus, results = rows(killed=3, survivors=1)
        stale = triage(results[3], commit="e" * 40)
        verdict = self.verdict(corpus, results, **{EXCEPTIONS: [stale]})
        self.assertIn("exceptions.valid", failed_ids(verdict))
        self.assertIn("is not the pinned commit", self.text(verdict))
        self.assertIn("mutation.triaged", failed_ids(verdict))

    # ---- the run itself ----

    def test_a_capped_run_is_a_dry_run_whatever_its_rate(self):
        """The old runbook promised the gate still demands 90% over what ran.
        Five killed of five is 100% and is not evidence."""
        corpus, results = rows(killed=5)
        verdict = self.verdict(corpus, results, limit=5)
        self.assertEqual(verdict.decision(), "DRY_RUN")
        self.assertEqual(verdict.failures, [])
        self.assertEqual(verdict.dry_run, [
            "the run was capped at 5 mutant(s) by params.mutation_limit: it recorded 5 of the "
            "5 mutant(s) the tool generated"])

    def test_a_mutant_the_tool_generated_must_have_a_record(self):
        """The old runner dropped a file the mutation tool failed on, and any
        mutant whose files it could not apply, without a word."""
        corpus, results = rows(killed=10)
        verdict = self.verdict(corpus, results[:7])
        self.assertIn("mutation.corpus_covered", failed_ids(verdict))
        said = next(c.detail for c in verdict.checks if c.id == "mutation.corpus_covered")
        self.assertIn("3 mutant(s) the tool generated have no record", said)
        self.assertEqual(set(re.findall(r"[0-9a-f]{16}", said)),
                         {gate.stable_id(m) for m in corpus[7:]})
        capped = self.verdict(corpus, results[:7], limit=7)
        self.assertNotIn("mutation.corpus_covered", failed_ids(capped))
        self.assertEqual(capped.decision(), "DRY_RUN")
        self.assertIn("it recorded 7 of the 10 mutant(s) the tool generated", capped.dry_run[0])

    def test_a_rate_that_only_rounds_to_the_threshold_does_not_meet_it(self):
        self.assertEqual(gate.kill_rate(35999, 40000), 90.0)
        self.assertFalse(gate.meets_threshold(35999, 40000))
        self.assertTrue(gate.meets_threshold(36000, 40000))
        self.assertTrue(gate.meets_threshold(18000, 20000))
        self.assertFalse(gate.meets_threshold(0, 0))

    def test_a_run_that_left_the_checkout_dirty_is_no_go(self):
        """The old runner copied mutants over the client's live source."""
        corpus, results = rows(killed=3)
        verdict = self.verdict(corpus, results, run={"tree_clean_after": False})
        self.assertIn("run.tree_clean_after", failed_ids(verdict))

    def test_build_info_that_holds_no_ast_is_no_go_and_says_why(self):
        """Without --build-info forge still writes a file into out/build-info/."""
        corpus, results = rows(killed=3)
        verdict = self.verdict(corpus, results, build_info="build-info-stub.json")
        self.assertIn("mutation.build_info", failed_ids(verdict))
        self.assertIn(f"{BUILD_INFO} holds no AST: no output.sources", self.text(verdict))
        self.assertIn("without --build-info", self.text(verdict))


    def test_a_record_with_no_count_is_still_refused(self):
        """Every full run before 2026-12-15 was recorded with no count, because the CLI
        wrote nothing when the shell set no cap. Such a record does not become GO by the
        CLI's repair: the gate cannot tell a full run from a capped one that lost its
        record, so it refuses both."""
        verdict = self.verdict(params={})
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("params.mutation_limit", failed_ids(verdict))


class TheLimitARunRecords(unittest.TestCase):
    """Found on 2026-12-15, by a full run of a synthetic engagement. The CLI recorded
    params.mutation_limit only when the shell set HACVSP_MUTATION_LIMIT, and the gate
    refused the record with "params.mutation_limit is None, not a count". Every earlier
    run had been capped, so no full run had been evaluated."""

    def params(self, shell_value):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HACVSP_MUTATION_LIMIT", None)
            if shell_value is not None:
                os.environ["HACVSP_MUTATION_LIMIT"] = shell_value
            return cli._stage_params(9)

    def test_a_full_run_records_that_it_was_not_capped(self):
        self.assertEqual(self.params(None), {"mutation_limit": 0})

    def test_a_capped_run_records_its_cap(self):
        self.assertEqual(self.params("5"), {"mutation_limit": 5})

    def test_no_other_stage_records_a_mutation_limit(self):
        self.assertEqual(cli._stage_params(10), {})


if __name__ == "__main__":
    unittest.main()
