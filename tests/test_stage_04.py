"""Stage 4. The old gate trusted two counts in a summary and never compared them
with the finding lists. The runner also filtered the findings itself."""
import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import engagement as eng_mod, findings, handoff, insights, main
from hacvsp import ledger as ledger_mod
from hacvsp.evidence import EvidenceError
from support import evaluate
from test_gates import FIXTURES

STAGE = 4
RAW = "EVENT_EMISSION_AUDIT.json"
HANDOFF = handoff.FILE


def with_handoff(audit, engagement="demo"):
    """A run's files: the audit, and the record of it the runner writes beside it."""
    return {RAW: audit, HANDOFF: handoff.from_audit(audit, engagement)}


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
        eng, run_id = self.build(STAGE, with_handoff(audit))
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
        eng, run_id = self.build(STAGE, with_handoff(self.audit(functions=0)))
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "GO")
        self.assertTrue(any("events.functions" in w for w in verdict.warnings))

    def test_findings_the_runner_already_suppressed_are_no_go(self):
        self.assertIn("audit.raw", self.failed(self.audit(suppressed=[finding()])))

    def test_a_finding_without_its_source_or_function_is_no_go(self):
        item = finding()
        del item["source"]
        eng, run_id = self.build(STAGE, {RAW: self.audit(missing=[item]), HANDOFF: {"stage": 4}})
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.failures)

    def test_a_suppression_naming_file_and_function_still_needs_a_ratification(self):
        eng, run_id = self.build(STAGE, with_handoff(self.audit(missing=[finding()])), **{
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


REAL = Path(__file__).resolve().parent / "fixtures" / "event-audit-20261215" / "EVENT_EMISSION_AUDIT.json"


def real_audit() -> dict:
    """Captured 2026-12-15 from a synthetic client (its Counter): one missing event, on a
    constructor that writes an owner. tests/fixtures/event-audit-20261215/README.md."""
    return json.loads(REAL.read_text())


class TheHandoff(support.FixtureCase):
    """The plan's section 5.11: Stage 4 records that its findings were handed to triage.
    The runner writes TRIAGE_HANDOFF.json from the audit, the gate derives it again and
    refuses a difference, and the inbox lists the latest run's record. One module,
    lib/hacvsp/handoff.py, holds the shape."""

    def failed(self, files: dict) -> set:
        eng, run_id = self.build(STAGE, files)
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.failures)
        return {c.id for c in verdict.checks if not c.ok}

    def test_the_real_audit_s_record(self):
        record = handoff.from_audit(real_audit(), "demo")
        self.assertEqual(record, {
            "stage": 4, "tool": "event-audit", "audit": "EVENT_EMISSION_AUDIT.json", "engagement": "demo",
            "counts": {"missing_events": 1, "indexing_warnings": 0},
            "findings": [{"id": "missing-event:src/Counter.sol::constructor", "kind": "missing-event",
                          "file": "src/Counter.sol", "contract": "Counter", "function": "constructor"}],
            "inbox": "hacvsp findings --engagement demo"})

    def test_an_audit_without_its_lists_gives_no_record(self):
        """Nothing is defaulted: an audit without a list, or with one that is not a list,
        gives no record. The runner's step fails on it, and the gate names it."""
        audit = real_audit()
        for broken in ({k: v for k, v in audit.items() if k != "indexing_warnings"},
                       {**audit, "missing_events": None}, {**audit, "missing_events": {}}):
            with self.subTest(broken=sorted(broken)):
                with self.assertRaises((KeyError, ValueError)):
                    handoff.from_audit(broken)
        clean = FIXTURES[STAGE]["run"][RAW]
        without = {k: v for k, v in clean.items() if k != "indexing_warnings"}
        failed = self.failed({RAW: without, HANDOFF: {"stage": 4}})
        self.assertIn("audit.indexing_warnings", failed)  # refused as an audit, before any record is read
        self.assertNotIn("handoff.derived", failed)

    def test_an_unindexed_event_s_id_names_the_event(self):
        """The tool's own shape for a warning (tools/event-audit/event_audit.py). No real
        audit here holds one; the shape is the tool's."""
        warning = finding("indexing_warnings")
        warning["issue"] = "no indexed identity topic (actor/target address, id)"
        record = handoff.from_audit({"missing_events": [], "indexing_warnings": [warning]})
        self.assertEqual(record["counts"], {"missing_events": 0, "indexing_warnings": 1})
        self.assertEqual(record["findings"], [{
            "id": "unindexed-event:src/Vault.sol::setFee:FeeSet", "kind": "unindexed-event",
            "file": "src/Vault.sol", "contract": "Vault", "function": "setFee", "event": "FeeSet"}])

    def test_write_leaves_what_from_audit_derives(self):
        audit, out = self.root / "run" / RAW, self.root / "run" / HANDOFF
        audit.parent.mkdir()
        audit.write_text(json.dumps(real_audit()))
        self.assertEqual(handoff.write(audit, out, "demo"), out)
        self.assertEqual(json.loads(out.read_text()), handoff.from_audit(real_audit(), "demo"))
        self.assertEqual(out.read_text(), json.dumps(handoff.from_audit(real_audit(), "demo"),
                                                     indent=2, sort_keys=True) + "\n")

    def test_a_run_without_the_record_is_no_go(self):
        """Until the record existed a run of the audit alone could be GO."""
        files = dict(FIXTURES[STAGE]["run"])
        del files[HANDOFF]
        self.assertIn(f"artifact:{HANDOFF}", self.failed(files))

    def test_a_record_that_is_not_the_audit_s_is_no_go(self):
        clean = FIXTURES[STAGE]["run"][RAW]  # no finding
        honest = handoff.from_audit(clean, "demo")
        lying = handoff.from_audit(real_audit(), "demo")  # a finding the clean audit does not have
        for about, record, ids in [
                ("counts", {**honest, "counts": {"missing_events": 1, "indexing_warnings": 0}},
                 {"handoff.counts"}),
                ("findings", lying, {"handoff.findings"}),  # the audit has none and the record names one
                ("a finding the audit does not have", {**honest, "findings": lying["findings"]},
                 {"handoff.findings"}),
                ("another engagement's", handoff.from_audit(clean, "other"), {"handoff.engagement"}),
                ("another inbox", {**handoff.from_audit(clean), "inbox": "hacvsp findings --engagement other"},
                 {"handoff.inbox"}),
                ("not an object", [1, 2], {"handoff.shape"})]:
            with self.subTest(about=about):
                failed = self.failed({RAW: clean, HANDOFF: record})
                self.assertTrue(ids <= failed, (about, failed))
                self.assertFalse([i for i in failed if i.startswith("events.")], failed)

    def test_the_whole_real_audit_is_judged_on_its_finding_not_on_its_record(self):
        audit = real_audit()
        eng, run_id = self.build(STAGE, with_handoff(audit))
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("events.missing", {c.id for c in verdict.checks if not c.ok})
        self.assertEqual([c.id for c in verdict.checks if not c.ok and c.id.startswith("handoff.")], [])

    def test_the_inbox_lists_what_the_latest_run_handed_over(self):
        keys = ("id", "kind", "severity", "title", "where", "detail", "suppress_fields")
        audit = real_audit()
        eng, run_id = self.build(STAGE, with_handoff(audit))
        verdict = evaluate(eng, STAGE, run_id)
        ledger_mod.append(eng.dir, ledger_mod.build_record(eng.dir, STAGE, verdict.to_dict()))
        shown = [{k: i[k] for k in keys} for i in insights.findings_data("demo", repo_root=eng.dir.parents[1])]
        self.assertEqual(shown, [{
            "id": "missing-event:src/Counter.sol::constructor", "kind": "event", "severity": "high",
            "title": "state changed without an event", "where": "src/Counter.sol:constructor",
            "detail": "Counter",
            "suppress_fields": {"tool": "event-audit", "finding_id": "missing-event",
                                "file": "src/Counter.sol", "function": "constructor"}}])
        clean = dict(FIXTURES[STAGE]["run"])
        run_id = eng.run(STAGE, clean)
        ledger_mod.append(eng.dir, ledger_mod.build_record(
            eng.dir, STAGE, evaluate(eng, STAGE, run_id).to_dict()))
        self.assertEqual(insights.findings_data("demo", repo_root=eng.dir.parents[1]), [])  # the latest found none

    def test_the_runner_writes_the_record_after_the_audit(self):
        runner = (support.ROOT / "stages" / "04-event-emission" / "run.sh").read_text()
        self.assertLess(runner.index(RAW), runner.index(HANDOFF))
        self.assertIn("handoff.write(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])", runner)
        self.assertIn('|| fail "the handoff to triage was not written"', runner)

    def test_the_runner_s_handoff_step_runs_as_written(self):
        """The step as run.sh holds it, run by bash on the host with the runner's own
        helper, on the real audit. The whole runner needs the pinned images, which this
        host's daemon holds for another branch."""
        lib = (support.ROOT / "stages" / "_lib.sh").read_text()
        helper = lib[lib.index("_hacvsp_py() {"):lib.index("}\n", lib.index("_hacvsp_py() {")) + 2]
        runner = (support.ROOT / "stages" / "04-event-emission" / "run.sh").read_text()
        start = runner.index('_hacvsp_py - "$ART/EVENT_EMISSION_AUDIT.json"')
        step = runner[start:runner.index("\nHANDOFF\n", start) + len("\nHANDOFF\n")]
        art, eng = self.root / "art", self.root / "engagements" / "demo"
        art.mkdir()
        eng.mkdir(parents=True)
        shutil.copy(REAL, art / RAW)
        env = {**os.environ, "PIPELINE": str(support.ROOT), "ART": str(art), "ENGAGEMENT_DIR": str(eng)}

        def run() -> subprocess.CompletedProcess:
            return subprocess.run(["bash", "-c", helper + "\n" + step], env=env, capture_output=True, text=True)

        done = run()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads((art / HANDOFF).read_text()), handoff.from_audit(real_audit(), "demo"))
        (art / RAW).write_text("{not json")  # an audit that cannot be read: the step fails
        self.assertNotEqual(run().returncode, 0)

    @staticmethod
    def recorder(eng):
        """Run Stage 4 on `files` and record the verdict, as the CLI does."""
        def record(files):
            run_id = eng.run(STAGE, files)
            ledger_mod.append(eng.dir, ledger_mod.build_record(
                eng.dir, STAGE, evaluate(eng, STAGE, run_id).to_dict()))
            return run_id
        return record

    def test_a_latest_run_without_a_usable_record_is_one_error_row_naming_the_run(self):
        """A run recorded before the record existed, or one whose record cannot be read: the
        register says so, in a row for Stage 4 that the inbox lists. It is not an empty
        list, and it is not the end of the inbox: every other stage is listed as it is."""
        clean = FIXTURES[STAGE]["run"][RAW]
        eng, _ = self.build(STAGE, {RAW: clean})
        record = self.recorder(eng)

        def inbox():
            return insights.findings_data("demo", repo_root=eng.dir.parents[1])

        older = record({RAW: clean})  # no record, as before the record existed
        self.assertEqual([(r["id"], r["status"], r["run_id"]) for r in inbox()],
                         [("stage-4:evidence", "error", older)])
        self.assertIn("sealed none", inbox()[0]["detail"])
        self.assertIn("run Stage 4 again", inbox()[0]["detail"])
        for broken in ("{not json", {"findings": [{"id": "x"}]}, {"findings": "none"}, [1]):
            with self.subTest(broken=broken):
                last = record({RAW: clean, HANDOFF: broken})
                self.assertEqual([(r["id"], r["status"], r["run_id"]) for r in inbox()],
                                 [("stage-4:evidence", "error", last)])
        record(with_handoff(real_audit()))
        # Each run that could not be read is named once, in a row that needs no hand.
        history, = [r for r in findings.register(eng.dir) if r["id"] == "stage-4:history"]
        self.assertEqual(history["status"], "incomplete")
        self.assertEqual(len(history["where"].split(", ")), 5)  # the first run and the four broken ones
        self.assertTrue(history["where"].startswith(older))
        shown = [i["id"] for i in inbox()]
        self.assertEqual(shown[-1], "missing-event:src/Counter.sol::constructor")
        self.assertEqual([i["id"] for i in insights.findings_data("demo", repo_root=eng.dir.parents[1])], shown)

    def test_the_command_lists_an_unusable_record_as_its_own_row(self):
        clean = FIXTURES[STAGE]["run"][RAW]
        for files, said_so in (({RAW: clean, HANDOFF: "{not json"}, "unparseable"),
                               ({RAW: clean}, "sealed none")):
            with self.subTest(said_so):
                eng, run_id = self.build(STAGE, files)
                ledger_mod.append(eng.dir, ledger_mod.build_record(
                    eng.dir, STAGE, evaluate(eng, STAGE, run_id).to_dict()))
                said, errors = io.StringIO(), io.StringIO()
                with mock.patch.object(eng_mod, "ENGAGEMENTS", eng.dir.parents[1] / "engagements"), \
                        mock.patch.object(insights.spec, "REPO_ROOT", eng.dir.parents[1]), \
                        contextlib.redirect_stdout(said), contextlib.redirect_stderr(errors):
                    main.main(["findings", "--engagement", "demo"])
                self.assertEqual(errors.getvalue(), "")
                self.assertEqual(len(said.getvalue().splitlines()), 1)
                self.assertIn("[error  ] stage 4  high     stage-4:evidence", said.getvalue())
                self.assertIn(f"the latest run's evidence cannot be read {run_id}", said.getvalue())
                self.assertIn(said_so, said.getvalue())

