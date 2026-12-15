"""Stage 12: Kontrol is read from `kontrol list` and from what `kontrol prove` printed.

`kontrol list` lists every proof on disk, from any run, and `kontrol prove` reports
a proof that is already there without running it. A run that stops early can leave
the list empty or a proof PENDING. So each record is tied to a function this run
selected, and a proof of the corpus has to land in exactly one bucket."""
import hashlib
import json
import unittest
from pathlib import Path

import support
from hacvsp import kontrol, spec
from hacvsp.evidence import EvidenceError
from hacvsp.gates import stage_12 as gate
from support import evaluate, failed_ids
from test_gates import VACUITY_DOC_12, forge_text, stage12_files, stage12_tools

STAGE = 12
ROOT = Path(__file__).resolve().parents[1]
KONTROL = ROOT / "tests" / "fixtures" / "kontrol-1.0.255"
HOLDS = "test_Proof_setThenRead"
BREAKS = "test_Proof_staysBelow100"


def text(name: str) -> str:
    return (KONTROL / name).read_text()


def listing(name: str) -> str:
    return f"out/build-info/{name}"


def tool(name: str, exit: int = 0, **extra) -> dict:
    return {"name": name, "exit": exit, "seconds": 1.0, "tolerated": False, "reason": "", **extra}


class ListReader(unittest.TestCase):
    def test_every_record_with_its_status_and_its_counts(self):
        records = kontrol.parse_list(text("list-fail.txt"))
        self.assertEqual(len(records), 18)
        by_name = {r["function"]: r for r in records}
        self.assertEqual(by_name["testProof_setThenRead"]["status"], "PASSED")
        failed = by_name["testProof_numberStaysBelow100"]
        self.assertEqual((failed["status"], failed["failing"], failed["terminal"]), ("FAILED", 1, 4))
        self.assertEqual(failed["id"], "test%ProofProbe.testProof_numberStaysBelow100(uint256):0")
        self.assertEqual((failed["contract"], failed["args"], failed["version"]),
                         ("test%ProofProbe", "uint256", 0))
        self.assertEqual(failed["counts"] if "counts" in failed else {k: failed[k] for k in kontrol.COUNTS},
                         {"nodes": 11, "pending": 0, "failing": 1, "vacuous": 0, "stuck": 0,
                          "terminal": 4, "refuted": 0, "bounded": 0})

    def test_a_list_with_nothing_on_it_is_empty(self):
        self.assertEqual(kontrol.parse_list(text("list-empty.txt")), [])

    def test_a_proof_that_ran_out_of_iterations_is_pending(self):
        records = kontrol.parse_list(text("list-pending.txt"))
        self.assertEqual([(r["function"], r["status"], r["pending"]) for r in records],
                         [("testProof_loop", "PENDING", 2)])

    def test_a_killed_run_leaves_a_record_pending(self):
        records = kontrol.parse_list(text("list-pending-killed.txt"))
        self.assertEqual([(r["function"], r["status"], r["pending"]) for r in records],
                         [("setUp", "PASSED", 0), ("testProof_setThenRead", "PENDING", 1)])

    def test_the_list_holds_the_proofs_of_earlier_runs_too(self):
        records = kontrol.parse_list(text("list-two-runs.txt"))
        self.assertEqual(len(records), 7)
        self.assertEqual({r["contract"] for r in records}, {"test%ProofProbe", "test%VacuityProbe"})

    def test_a_status_this_reader_has_not_captured_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "status this reader has not captured"):
            kontrol.parse_list(text("list-pass.txt").replace("ProofStatus.PASSED", "ProofStatus.STUCK"))
        with self.assertRaisesRegex(EvidenceError, "status this reader has not captured"):
            kontrol.parse_list(text("list-pass.txt").replace("ProofStatus.PASSED", "passed"))

    def test_a_count_that_is_not_a_count_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "vacuous is 'one'"):
            kontrol.parse_list(text("list-pass.txt").replace("vacuous: 0", "vacuous: one"))

    def test_a_record_without_one_of_its_counts_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "has no vacuous"):
            kontrol.parse_list(text("list-pass.txt").replace("    vacuous: 0\n", ""))

    def test_a_line_in_a_shape_this_reader_does_not_know_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "line 3 is in a shape"):
            kontrol.parse_list("APRProof: test%A.setUp():0\n    status: ProofStatus.PASSED\nsomething else\n")

    def test_an_id_in_another_shape_is_an_error(self):
        for bad in ("setUp", "a.b(c", "test%A.setUp():x"):
            with self.subTest(id=bad), self.assertRaises(EvidenceError):
                kontrol.split_id(bad)

    def test_an_id_splits_into_contract_function_args_and_version(self):
        self.assertEqual(kontrol.split_id("lib%forge-std%src%Vm.eth_getProof(address,bytes32[],uint256):0"),
                         {"id": "lib%forge-std%src%Vm.eth_getProof(address,bytes32[],uint256):0",
                          "contract": "lib%forge-std%src%Vm", "function": "eth_getProof",
                          "args": "address,bytes32[],uint256", "version": 0})
        self.assertEqual(kontrol.split_id("test%A.init")["version"], None)
        self.assertEqual(kontrol.split_id("test%A.setUp():0")["args"], "")


class ProveReader(unittest.TestCase):
    def test_the_functions_the_run_selected_and_the_result_of_each(self):
        log = kontrol.parse_prove(text("prove-fail.log"))
        self.assertEqual(len(log["selected"]), 19)
        self.assertEqual(len(log["markers"]), 19)
        # A long name wraps at 80 columns: onto the next line, with no indent.
        self.assertIn("lib%forge-std%src%VmSafe.eth_getProof(address,bytes32[],uint256)", log["selected"])
        self.assertIn("lib%forge-std%src%Vm.eth_getProof(address,bytes32[],uint256)", log["selected"])
        self.assertIn(("PASSED", "lib%forge-std%src%VmSafe.eth_getProof(address,bytes32[],uint256):0"),
                      log["markers"])
        # A marker's long id is printed on the line under it, with no indent.
        self.assertIn(("PASSED", "lib%forge-std%src%Vm.eth_getProof(address,bytes32[],uint256):0"),
                      log["markers"])
        self.assertEqual(log["failures"], "1 Failure nodes. (0 pending and 1 failing)")
        self.assertIn(("FAILED", "test%ProofProbe.testProof_numberStaysBelow100(uint256):0"), log["markers"])

    def test_a_run_with_one_proof_that_holds(self):
        log = kontrol.parse_prove(text("prove-pass.log"))
        self.assertEqual(log["selected"], ["test%ProofProbe.testProof_setThenRead(uint256)"])
        self.assertEqual(log["markers"], [("PASSED", "test%ProofProbe.testProof_setThenRead(uint256):0")])
        self.assertIsNone(log["failures"])

    def test_a_run_whose_match_selects_nothing_prints_no_function(self):
        log = kontrol.parse_prove(text("prove-none.log"))
        self.assertEqual((log["selected"], log["markers"]), ([], []))

    def test_a_pending_proof_is_printed_failed(self):
        log = kontrol.parse_prove(text("prove-pending.log"))
        self.assertEqual(log["markers"], [("FAILED", "test%VacuityProbe.testProof_loop(uint256):0")])

    def test_a_killed_run_prints_no_result(self):
        log = kontrol.parse_prove(text("prove-killed.log"))
        self.assertEqual(len(log["selected"]), 1)
        self.assertEqual(log["markers"], [])

    def test_an_empty_log_is_an_error(self):
        for empty in ("", "\n"):
            with self.subTest(text=empty), self.assertRaisesRegex(EvidenceError, "wrote nothing"):
                kontrol.parse_prove(empty)

    def test_a_marker_with_no_id_after_it_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "followed by no id"):
            kontrol.parse_prove("🏃 Running Kontrol proofs 🏃 \n✨ PROOF PASSED ✨ \n⏳ Time: 23s ⏳\n")

    def test_stderr_names_what_fail_fast_stopped_and_what_is_not_a_test(self):
        err = kontrol.parse_stderr(text("prove-fail.err"))
        self.assertEqual(err["early"], ["test%ProofProbe.testProof_numberStaysBelow100(uint256):0"])
        self.assertEqual(err["not_tests"], 17)
        self.assertIsNone(err["error"])

    def test_a_crash_on_stderr_is_its_last_line(self):
        self.assertEqual(kontrol.parse_stderr(text("prove-none.err"))["error"],
                         "ValueError: Test identifiers not found: {'testProof_nothingMatches'}")
        self.assertIn("DefaultError: Runtime error", kontrol.parse_stderr(text("prove-solver.err"))["error"])
        self.assertIsNone(kontrol.parse_stderr(text("prove-killed.err"))["error"])
        self.assertIsNone(kontrol.parse_stderr("")["error"])


class BuildReader(unittest.TestCase):
    def test_the_success_line(self):
        self.assertIsNone(kontrol.parse_build(text("build.log")))

    def test_why_it_failed_with_the_compiler_s_own_errors(self):
        self.assertEqual(kontrol.parse_build(text("build-fail.log")),
                         "Couldn't forge build! Error: Compiler run failed: Error (2314): Expected "
                         "identifier but got reserved keyword 'of'")

    def test_a_reason_that_wrapped_is_joined(self):
        log = "🔨 Building Kontrol project 🔨 \nAn error occurred while building your Kontrol project: [Errno 1] Operation not \npermitted: 'out/kompiled/requires/lemmas.k'\n"
        self.assertEqual(kontrol.parse_build(log),
                         "[Errno 1] Operation not permitted: 'out/kompiled/requires/lemmas.k'")

    def test_an_empty_build_log_is_an_error(self):
        with self.assertRaisesRegex(EvidenceError, "wrote nothing"):
            kontrol.parse_build("")

    def test_what_kontrol_counts_as_a_test(self):
        self.assertTrue(kontrol.is_test("test_Proof_x"))
        self.assertTrue(kontrol.is_test("prove_x"))
        self.assertTrue(kontrol.is_test("check_x"))
        self.assertFalse(kontrol.is_test("counter"))
        self.assertFalse(kontrol.is_test("setUp"))


DOC_TWO = ("# Kontrol vacuity\n\n## test_Proof_setThenRead\n\n`value` is the proof's argument.\n\n"
           "## test_Proof_staysBelow100\n\n`value` is the proof's argument.\n")
HOLDS_LOG, HOLDS_LIST = "prove-holds.log", "list-holds.txt"


class Stage12(support.FixtureCase):
    def verdict(self, files=None, tools=None, run=None, **engagement):
        """The clean run, with `files`, `tools` and the engagement's files replaced."""
        engagement.setdefault("review/KONTROL_VACUITY.md", VACUITY_DOC_12)
        files = {**stage12_files(), **(files or {})}
        tools = stage12_tools() if tools is None else tools
        eng, run_id = self.build(STAGE, files, tools=[dict(t) for t in tools], run=run, **engagement)
        return evaluate(eng, STAGE, run_id)

    def check(self, verdict, id):
        return next(c for c in verdict.checks if c.id == id)

    def two(self, log: str, listing: str, prove_exit: int, doc: str = DOC_TWO):
        """A run over the two-proof corpus, where one proof fails."""
        return self.verdict(
            {"out/build-info/probe.json": forge_text("build-info-proofs-two.json"),
             "kontrol-prove.log": text(log), "kontrol-prove.err": text("prove-two.err"),
             "kontrol-list.txt": text(listing)},
            tools=stage12_tools(prove_exit), **{"review/KONTROL_VACUITY.md": doc})

    # ---- a proof that holds ----

    def test_a_proof_that_holds_is_go(self):
        verdict = self.verdict()
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.dry_run, [])
        self.assertEqual(verdict.details["kontrol"], {
            "expected": [HOLDS], "passed": [HOLDS], "failed": [], "errored": [], "timed_out": [],
            "other_selected": {"passed": 0, "failed": [], "errored": []},
            "records": 1, "prove_calls": 1})
        doc = verdict.details["vacuity_doc"]
        self.assertEqual(doc, {"path": "review/KONTROL_VACUITY.md",
                               "sha256": hashlib.sha256(VACUITY_DOC_12.encode()).hexdigest(),
                               "bytes": len(VACUITY_DOC_12.encode())})

    def test_a_proof_that_passed_on_its_second_iteration_is_read_like_any_pass(self):
        files = {"kontrol-prove.log": text("prove-iter2.log"), "kontrol-list.txt": text("list-iter2.txt")}
        self.assertEqual(self.verdict(files).decision(), "GO")

    # ---- the four buckets ----

    def test_one_failed_proof_is_no_go_and_is_in_the_failed_bucket(self):
        verdict = self.two("prove-two.log", "list-two.txt", prove_exit=1)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("proofs.none_failed", failed_ids(verdict))
        self.assertIn(BREAKS, self.check(verdict, "proofs.none_failed").detail)
        said = verdict.details["kontrol"]
        self.assertEqual((said["passed"], said["failed"], said["errored"], said["timed_out"]),
                         ([HOLDS], [BREAKS], [], []))
        # Exit 1 is how Kontrol says a proof failed.
        self.assertNotIn("prove.exits", failed_ids(verdict))

    def test_exit_one_with_nothing_failed_or_pending_is_errored(self):
        verdict = self.verdict(tools=stage12_tools(prove_exit=1))
        self.assertIn("call 1 exited 1 and no selected proof is FAILED or PENDING",
                      self.check(verdict, "prove.exits").detail)

    def test_a_proof_with_no_record_is_errored(self):
        verdict = self.two("prove-two.log", HOLDS_LIST, prove_exit=0)
        self.assertIn(f"{BREAKS}: kontrol list holds 0 record(s) of it",
                      self.check(verdict, "proofs.none_errored").detail)
        self.assertNotIn("proofs.none_failed", failed_ids(verdict))

    def test_a_proof_the_match_did_not_select_is_errored(self):
        verdict = self.two(HOLDS_LOG, HOLDS_LIST, prove_exit=0)
        self.assertIn(f"{BREAKS}: the run selected it 0 time(s)",
                      self.check(verdict, "proofs.none_errored").detail)

    def test_a_run_that_stopped_early_and_left_no_record_is_errored(self):
        files = {"kontrol-prove.log": text("prove-iter1.log"),
                 "kontrol-prove.err": text("prove-iter1.err"),
                 "kontrol-list.txt": text("list-after-iter1.txt")}
        verdict = self.verdict(files, tools=stage12_tools(prove_exit=1))
        self.assertIn(f"{HOLDS}: kontrol list holds 0 record(s) of it",
                      self.check(verdict, "proofs.none_errored").detail)
        self.assertIn("prove.exits", failed_ids(verdict))

    def test_a_run_killed_by_its_clock_is_errored(self):
        files = {"kontrol-prove.log": text("prove-killed-proof.log"),
                 "kontrol-prove.err": text("prove-killed-proof.err"),
                 "kontrol-list.txt": text("list-after-killed.txt")}
        verdict = self.verdict(files, tools=stage12_tools(prove_exit=137))
        self.assertIn("call 1 was killed with exit 137", self.check(verdict, "prove.exits").detail)
        self.assertIn("proofs.none_errored", failed_ids(verdict))

    def test_a_pending_record_after_a_killed_call_is_timed_out(self):
        """No run on this corpus left a PENDING record, so the status is set to it here."""
        pending = text(HOLDS_LIST).replace("ProofStatus.PASSED", "ProofStatus.PENDING")
        verdict = self.verdict({"kontrol-list.txt": pending}, tools=stage12_tools(prove_exit=124))
        self.assertIn("proofs.none_timed_out", failed_ids(verdict))
        self.assertNotIn("proofs.none_errored", failed_ids(verdict))
        self.assertEqual(verdict.details["kontrol"]["timed_out"], [HOLDS])
        # The same record where no call was killed is errored.
        verdict = self.verdict({"kontrol-list.txt": pending})
        self.assertIn("proofs.none_errored", failed_ids(verdict))
        self.assertNotIn("proofs.none_timed_out", failed_ids(verdict))

    # ---- a record is more than its status ----

    def test_a_record_that_says_passed_with_a_node_pending_is_errored(self):
        listing = text(HOLDS_LIST).replace("    pending: 0", "    pending: 1")
        verdict = self.verdict({"kontrol-list.txt": listing})
        self.assertIn(f"{HOLDS}: a record that says PASSED with 1 pending",
                      self.check(verdict, "proofs.none_errored").detail)

    def test_an_admitted_proof_is_errored(self):
        listing = text(HOLDS_LIST).replace("admitted: False", "admitted: True")
        verdict = self.verdict({"kontrol-list.txt": listing})
        self.assertIn("its record says admitted", self.check(verdict, "proofs.none_errored").detail)

    def test_a_record_the_run_printed_no_result_for_is_errored(self):
        log = "".join(line + "\n" for line in text(HOLDS_LOG).splitlines()
                      if "PROOF PASSED" not in line and not line.startswith("⏳"))
        verdict = self.verdict({"kontrol-prove.log": log})
        self.assertIn(f"{HOLDS}: kontrol prove printed no result for it",
                      self.check(verdict, "proofs.none_errored").detail)

    def test_a_marker_that_disagrees_with_the_record_is_errored(self):
        log = text(HOLDS_LOG).replace("✨ PROOF PASSED ✨", "❌ PROOF FAILED ❌")
        self.assertNotEqual(log, text(HOLDS_LOG))
        verdict = self.verdict({"kontrol-prove.log": log})
        self.assertIn("kontrol prove printed FAILED where its record says PASSED",
                      self.check(verdict, "proofs.none_errored").detail)

    # ---- what is on disk ----

    def test_a_record_from_an_earlier_run_fails_the_run(self):
        files = {"kontrol-prove.log": text("prove-with-stale.log"),
                 "kontrol-list.txt": text("list-with-stale.txt")}
        verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        said = self.check(verdict, "proofs.no_stale_record").detail
        self.assertIn("its directory was not empty", said)
        self.assertIn("BreaksProbe.test_Proof_staysBelow100", said)

    def test_a_function_the_match_selected_that_is_not_a_proof_needs_a_record_too(self):
        files = {"out/build-info/probe.json": forge_text("build-info-probes.json"),
                 "kontrol-prove.log": text("prove-fail.log"), "kontrol-prove.err": text("prove-fail.err"),
                 "kontrol-list.txt": text("list-fail.txt")}
        verdict = self.verdict(files, tools=stage12_tools(prove_exit=1))
        self.assertIn("corpus.proofs", failed_ids(verdict))
        self.assertIn("proofs.selected_failed", failed_ids(verdict))
        self.assertIn("testProof_numberStaysBelow100", self.check(verdict, "proofs.selected_failed").detail)
        self.assertEqual(verdict.details["kontrol"]["other_selected"]["passed"], 17)
        self.assertTrue(any("17 function(s) that are not tests" in w for w in verdict.warnings),
                        verdict.warnings)

    def test_a_corrupted_prove_log_names_its_file(self):
        verdict = self.verdict({"kontrol-prove.log": "{not json"})
        self.assertIn("kontrol-prove.log names no function under Selected functions",
                      self.check(verdict, "prove.selected_functions").detail)

    # ---- the vacuity document ----

    def test_the_document_has_to_name_every_proof_that_passed(self):
        verdict = self.verdict(**{"review/KONTROL_VACUITY.md": "# Kontrol vacuity\n\nNothing here.\n"})
        self.assertIn("vacuity.doc", failed_ids(verdict))
        self.assertIn(HOLDS, self.check(verdict, "vacuity.doc").detail)
        # A proof that failed is not one the document has to account for.
        verdict = self.two("prove-two.log", "list-two.txt", 1,
                           doc="# Kontrol vacuity\n\n## test_Proof_setThenRead\n\n`value`.\n")
        self.assertNotIn("vacuity.doc", failed_ids(verdict))

    def test_a_missing_document_is_no_go(self):
        eng, run_id = self.build(STAGE, stage12_files(), tools=stage12_tools())
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("file:review/KONTROL_VACUITY.md", failed_ids(verdict))

    def test_a_proof_with_vacuous_nodes_is_named_in_a_warning(self):
        """No capture has the count above zero. Here it is set to one."""
        listing = text(HOLDS_LIST).replace("vacuous: 0", "vacuous: 1")
        verdict = self.verdict({"kontrol-list.txt": listing})
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertTrue(any(HOLDS in w for w in verdict.warnings), verdict.warnings)

    # ---- the calls and the build ----

    def test_a_build_that_failed_is_no_go_and_says_why(self):
        tools = [dict(t, exit=1) if t["name"] == "kontrol build" else dict(t) for t in stage12_tools()]
        verdict = self.verdict({"kontrol-build.log": text("build-fail.log")}, tools=tools)
        self.assertIn("build.ran", failed_ids(verdict))
        self.assertIn("kontrol-build.log: kontrol build did not build the project: Couldn't forge build!",
                      self.check(verdict, "build.succeeded").detail)

    def test_kontrol_list_must_have_exited_zero(self):
        tools = [dict(t, exit=1) if t["name"] == "kontrol list" else dict(t) for t in stage12_tools()]
        self.assertIn("list.ran", failed_ids(self.verdict(tools=tools)))

    def test_a_crash_in_prove_is_no_go(self):
        files = {"kontrol-prove.log": text("prove-none.log"), "kontrol-prove.err": text("prove-none.err"),
                 "kontrol-list.txt": text("list-empty.txt")}
        verdict = self.verdict(files, tools=stage12_tools(prove_exit=1))
        self.assertIn("ValueError: Test identifiers not found", self.check(verdict, "prove.no_crash").detail)
        self.assertIn(f"{HOLDS}: the run selected it 0 time(s)",
                      self.check(verdict, "proofs.none_errored").detail)

    def test_a_tolerated_prove_call_is_not_evidence(self):
        tools = [dict(t, tolerated=True, reason="slow") if t["name"] == "kontrol prove" else dict(t)
                 for t in stage12_tools()]
        self.assertIn("call 1 was tolerated", self.check(self.verdict(tools=tools), "prove.exits").detail)

    def test_no_prove_call_at_all_is_no_go(self):
        tools = [t for t in stage12_tools() if t["name"] != "kontrol prove"]
        self.assertIn("prove.ran", failed_ids(self.verdict(tools=tools)))

    def test_a_second_compiler_is_no_go_and_named(self):
        """forge in the Kontrol image picked 0.8.33 where foundry.toml named no compiler.
        What was compiled is kept in the details (D20). The gate fails on it: plan D58
        has Stage 12 block once Stage 2 records the compiler of the build, which it
        does since D63. Until then this was a warning beside a GO. The check is the one
        every gate shares (D64)."""
        built = forge_text("build-info-proofs-holds.json").replace('"solcVersion":"0.8.38"',
                                                                   '"solcVersion":"0.8.33"')
        self.assertNotEqual(built, forge_text("build-info-proofs-holds.json"))
        verdict = self.verdict({"out/build-info/probe.json": built})
        self.assertEqual(verdict.decision(), "NO_GO")
        carried = [c["version"] for c in spec.compilers()]
        self.assertEqual(verdict.details["compiler"], {"used": ["0.8.33"], "carried": carried})
        failed = self.check(verdict, "build.compiler")
        self.assertEqual((failed.ok, failed.detail),
                         (False, f"compiled with solc 0.8.33; the tools image carries {', '.join(carried)}"))

    def test_the_pinned_compiler_is_recorded_and_raises_no_warning(self):
        verdict = self.verdict()
        self.assertEqual(verdict.details["compiler"],
                         {"used": ["0.8.38"], "carried": [c["version"] for c in spec.compilers()]})
        # The check is there and passes; no warning comes of it.
        self.assertTrue(self.check(verdict, "build.compiler").ok)
        self.assertNotIn("build.compiler", [c.id for c in verdict.checks if not c.ok])

    def test_a_build_info_that_records_no_compiler_is_no_go(self):
        built = forge_text("build-info-proofs-holds.json").replace('"solcVersion":"0.8.38"',
                                                                   '"solcRemoved":"0.8.38"')
        self.assertNotEqual(built, forge_text("build-info-proofs-holds.json"))
        verdict = self.verdict({"out/build-info/probe.json": built})
        self.assertIn("does not record solcVersion", self.check(verdict, "build.compiler").detail)

    def test_a_build_with_no_proof_function_is_no_go(self):
        verdict = self.verdict({"out/build-info/probe.json": forge_text("build-info-probes.json")})
        self.assertIn("corpus.proofs", failed_ids(verdict))

    # ---- the run itself ----

    def test_a_run_that_left_the_checkout_dirty_is_no_go(self):
        self.assertIn("run.tree_clean_after", failed_ids(self.verdict(run={"tree_clean_after": False})))

    def test_a_run_on_another_commit_is_no_go(self):
        self.assertIn("run.commit", failed_ids(self.verdict(run={"commit": "d" * 40})))


class SpecSaysWhatTheGateChecks(unittest.TestCase):
    """The owner ruled on 2026-12-12 that this entry describes what the gate checks. It
    used to promise a coverage check, and Kontrol 1.0.255 has no command for one."""

    def setUp(self):
        spec = json.loads((ROOT / "SPEC.json").read_text())
        self.stage = next(s for s in spec["stages"] if s["order"] == 12)

    def test_the_components_are_the_three_commands_the_stage_runs(self):
        self.assertEqual(self.stage["software"][0]["components"],
                         ["kontrol build", "kontrol prove --match-test", "kontrol list"])

    def test_nothing_in_the_entry_promises_a_coverage_check(self):
        text = json.dumps(self.stage).lower()
        for promise in ("view-coverage", "coverage threshold", "coverage-enforced", "non-trivial branch"):
            with self.subTest(promise=promise):
                self.assertNotIn(promise, text)

    def test_the_criteria_name_what_the_gate_reads(self):
        criteria = self.stage["gate"]["criteria"]
        self.assertIn("every proof recorded PASSED by `kontrol list`", criteria)
        self.assertIn("the vacuity document names every proof that passed", criteria)

    def test_the_entry_names_the_checks_the_gate_makes_of_a_record(self):
        said = " ".join(self.stage["requirements"]["spec_verification"]).lower()
        for count in gate.OPEN:
            with self.subTest(count=count):
                self.assertIn(count, said)
        self.assertIn("terminal", said)
        self.assertIn("admitted", said)
        self.assertIn("subproof", said)


if __name__ == "__main__":
    unittest.main()
