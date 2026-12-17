"""lib/hacvsp/findings.py: the findings of an engagement, from its sealed runs.

The owner's review of b24fe06 (2026-12-18): "hacvsp findings still reads v0.1.0 fixed
paths ... only Stage 4 reads run-scoped evidence, so the inbox isn't usable for triage
yet", and the board's ask for a minimal register with stable IDs, a status and the
commits a finding was seen at and went away.

Every artifact here is a real capture: tests/fixtures/runs-20261215/ (three files of one
synthetic client's sealed runs, 2026-12-15), tests/fixtures/solc-0.8.38/counter-all.json
and tests/fixtures/hevm-0.58.0/both.txt.
"""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import engagement as eng_mod, findings, insights, main
from hacvsp import ledger as ledger_mod
from hacvsp.evidence import EvidenceError
from support import Engagement

FIX = support.ROOT / "tests" / "fixtures"
RUNS = FIX / "runs-20261215"
OLD, NEW = "1" * 40, "2" * 40


def pinned(commit: str) -> dict:
    """An engagement.json pinned at `commit`."""
    return support.config(target={"repo": "https://example.invalid/demo", "commit": commit, "subdir": None})
KEYS = ("id", "kind", "severity", "title", "where", "detail", "suppress_fields")


def real(name: str):
    return json.loads((RUNS / name).read_text())


def text(path: Path) -> str:
    return path.read_text()


class Register(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._n = 0
        self.addCleanup(self._tmp.cleanup)

    def recorded(self, stage: int, files: dict, commit: str = OLD, details: dict | None = None,
                 eng: Engagement | None = None) -> tuple[Engagement, str]:
        """A sealed run of `files` at `commit`, its verdict in the ledger."""
        if eng is None:
            self._n += 1
            eng = Engagement(self.root / f"reg-{self._n}", commit=commit)
        eng.commit = commit
        run_id = eng.run(stage, files)
        ledger_mod.append(eng.dir, ledger_mod.build_record(eng.dir, stage, {
            "decision": "NO_GO", "run_id": run_id, "details": details or {}, "failures": [], "warnings": []},
            run_meta={"run_id": run_id, "target": {"commit": commit}}))
        return eng, run_id

    def rows(self, eng: Engagement, stage: int) -> list[dict]:
        return [r for r in findings.register(eng.dir) if r["stage"] == stage]

    def suppression(self, eng: Engagement, **fields) -> None:
        eng.write("governance/suppressions.json", [{
            "tool": "slither", "finding_id": "arbitrary-send-eth", "file": "src/Probe.sol",
            "function": "sends_eth", "line_range": "", "package": "", "commit": OLD,
            "justification": "bounded by the router", "reviewer": "anvil0", **fields}])

    def test_the_real_captures_read_whole(self):
        static, _ = self.recorded(3, {"static-analysis-summary.json": real("static-analysis-summary.json")})
        rows = self.rows(static, 3)
        self.assertEqual(len(rows), 18)
        self.assertEqual({r["status"] for r in rows}, {"open"})
        first = next(r for r in rows if r["id"] == "slither:arbitrary-send-eth:src/Probe.sol:sends_eth")
        self.assertEqual((first["severity"], first["tool"], first["where"]), ("high", "slither", "src/Probe.sol:20-22"))
        self.assertEqual(first["suppress_fields"], {"tool": "slither", "finding_id": "arbitrary-send-eth",
                                                    "file": "src/Probe.sol", "function": "sends_eth",
                                                    "line_range": "20-22"})
        self.assertEqual((first["first_seen"], first["last_seen"]),
                         ({"commit": OLD, "run_id": first["run_id"]},) * 2)
        self.assertTrue(all(k in first for k in KEYS + ("stage", "status", "seen", "commit", "run_id")))

        core = {"mutation": {"core_files": ["src/Counter.sol"]}}
        mutants, _ = self.recorded(9, {"mutation-report.json": real("mutation-report.json")}, details=core)
        rows = self.rows(mutants, 9)
        self.assertEqual(len(rows), 20)
        self.assertEqual(rows[0]["id"], "mutant:" + real("mutation-report.json")["survivors"][0]["id"])
        self.assertEqual({r["severity"] for r in rows if r["core"]}, {"high"})
        self.assertEqual({r["severity"] for r in rows if not r["core"]}, {"low"})

        symbolic, _ = self.recorded(11, {
            "mythril/src/Probe.sol.json": text(RUNS / "mythril/src/Probe.sol.json"),
            "mythril/src/Counter.sol.json": text(RUNS / "mythril/src/Counter.sol.json"),
            "smt/src/Counter.sol.out.json": text(FIX / "solc-0.8.38/counter-all.json"),
            "smt/src/Probe.sol.out.json": text(RUNS / "smt/src/Probe.sol.out.json"),
            "hevm-report.txt": text(FIX / "hevm-0.58.0/both.txt")})
        rows = self.rows(symbolic, 11)
        self.assertEqual(len([r for r in rows if r["tool"] == "mythril"]), 9)
        one = next(r for r in rows if r["id"] == "mythril:SWC-107:src/Probe.sol:LintProbe.withdraw(uint256):32")
        self.assertEqual((one["severity"], one["where"]), ("low", "src/Probe.sol:32"))
        self.assertEqual([r["id"] for r in rows if r["tool"] == "solc-smtchecker"],
                         ["smt:CHC:Overflow (resulting value larger than 2**256 - 1):src/Counter.sol:31"])
        self.assertEqual([r["id"] for r in rows if r["tool"] == "hevm"], ["hevm:test_Proof_staysBelow100"])
        files = [r for r in rows if r["id"].startswith("mythril-unanalyzed:")]
        self.assertEqual(files, [])  # the verdict's details name none

    def test_entered_by_a_suppression_of_the_pinned_commit(self):
        eng, _ = self.recorded(3, {"static-analysis-summary.json": real("static-analysis-summary.json")})
        self.suppression(eng)
        rows = self.rows(eng, 3)
        self.assertEqual(len(rows), 18)
        entered = [r for r in rows if r["status"] == "entered"]
        self.assertEqual([r["id"] for r in entered], ["slither:arbitrary-send-eth:src/Probe.sol:sends_eth"])
        self.assertNotIn(entered[0]["id"], [r["id"] for r in findings.inbox(eng.dir)])
        eng.write("governance/suppressions.json", [{
            "tool": "slither", "finding_id": "arbitrary-send-eth", "file": "src/Probe.sol", "function": "sends_eth",
            "line_range": "", "package": "", "commit": NEW, "justification": "for another commit",
            "reviewer": "anvil0"}])
        self.assertEqual({r["status"] for r in self.rows(eng, 3)}, {"open"})  # not this commit's entry

    def test_entered_by_a_mutation_exception(self):
        report = real("mutation-report.json")
        survivor = report["survivors"][3]
        eng, _ = self.recorded(9, {"mutation-report.json": report})
        eng.write("governance/EXCEPTIONS.json", [{
            "tool": "forge-mutate", "finding_id": survivor["id"], "file": survivor["file"], "kind": "mutation",
            "function": "setX", "commit": OLD, "justification": "equivalent mutant", "reviewer": "anvil0"}])
        entered = [r for r in self.rows(eng, 9) if r["status"] == "entered"]
        self.assertEqual([r["id"] for r in entered], ["mutant:" + survivor["id"]])

    def test_fixed_carries_the_commits_it_was_seen_at_and_went_away(self):
        report = real("mutation-report.json")
        first = self.recorded(9, {"mutation-report.json": report})
        eng, old_run = first
        eng.write("engagement.json", pinned(NEW))
        fewer = {**report, "survivors": report["survivors"][5:], "survived": 15}
        _, new_run = self.recorded(9, {"mutation-report.json": fewer}, commit=NEW, eng=eng)
        rows = self.rows(eng, 9)
        self.assertEqual(len(rows), 20)
        fixed = [r for r in rows if r["status"] == "fixed"]
        self.assertEqual(len(fixed), 5)
        self.assertEqual({(r["first_seen"]["commit"], r["last_seen"]["commit"], r["after"]["commit"]) for r in fixed},
                         {(OLD, OLD, NEW)})
        self.assertEqual({(r["first_seen"]["run_id"], r["after"]["run_id"]) for r in fixed}, {(old_run, new_run)})
        self.assertEqual(len([r for r in rows if r["status"] == "open"]), 15)
        self.assertEqual(len(findings.inbox(eng.dir)), 15)  # what went away needs no hand

    def test_stale_when_the_latest_verdict_is_for_another_commit(self):
        eng, _ = self.recorded(3, {"static-analysis-summary.json": real("static-analysis-summary.json")})
        eng.write("engagement.json", pinned(NEW))
        rows = self.rows(eng, 3)
        self.assertEqual({r["status"] for r in rows}, {"stale"})
        self.assertEqual(len(findings.inbox(eng.dir)), 18)

    def test_a_latest_run_that_cannot_be_read_is_an_error_never_a_pass(self):
        first = self.recorded(3, {"static-analysis-summary.json": real("static-analysis-summary.json")})
        eng, _ = first
        eng.write("engagement.json", pinned(NEW))
        second = self.recorded(3, {"static-analysis-summary.json": real("static-analysis-summary.json")}, commit=NEW,
                               eng=eng)
        (eng.dir / "artifacts" / "runs" / second[1] / "static-analysis-summary.json").write_text("{}")
        rows = findings.register(eng.dir)
        broken = next(r for r in rows if r["id"] == "stage-3:evidence")
        self.assertEqual((broken["status"], broken["run_id"]), ("error", second[1]))
        self.assertIn("the seal does not hold", broken["detail"])
        self.assertEqual({r["status"] for r in rows if r["stage"] == 3 and r["kind"] == "static"}, {"error"})
        self.assertIn(broken["id"], [r["id"] for r in findings.inbox(eng.dir)])

    def test_stage_4_without_its_record_is_said_not_skipped(self):
        handoff = {"stage": 4, "tool": "event-audit", "audit": "EVENT_EMISSION_AUDIT.json", "engagement": "demo",
                   "counts": {"missing_events": 0, "indexing_warnings": 0}, "findings": [],
                   "inbox": "hacvsp findings --engagement demo"}
        eng, _ = self.recorded(4, {"EVENT_EMISSION_AUDIT.json": {}})
        row = next(r for r in findings.register(eng.dir) if r["stage"] == 4)
        self.assertEqual((row["id"], row["status"]), ("stage-4:evidence", "error"))
        self.assertIn("run Stage 4 again", row["detail"])
        _, latest = self.recorded(4, {"EVENT_EMISSION_AUDIT.json": {}, "TRIAGE_HANDOFF.json": handoff}, eng=eng)
        history, = [r for r in findings.register(eng.dir) if r["stage"] == 4]  # a clean audit lists no finding
        self.assertEqual((history["id"], history["status"], history["run_id"]), ("stage-4:history", "incomplete", latest))
        self.assertIn("earlier runs cannot be read", history["title"])
        self.assertEqual([r["id"] for r in findings.inbox(eng.dir)], [])  # and nothing in it needs a hand

    def test_stage_12_lists_what_kontrol_did_not_pass_from_the_verdict(self):
        details = {"kontrol": {"passed": ["test_Proof_ok"], "failed": ["test_Proof_a"],
                               "errored": ["test_Proof_b"], "timed_out": ["test_Proof_c"]}}
        eng, _ = self.recorded(12, {}, details=details)
        rows = self.rows(eng, 12)
        self.assertEqual([(r["id"], r["title"]) for r in rows], [
            ("kontrol:test_Proof_a", "proof failed: test_Proof_a"),
            ("kontrol:test_Proof_b", "proof errored: test_Proof_b"),
            ("kontrol:test_Proof_c", "proof timed out: test_Proof_c")])

    def test_a_governance_file_that_cannot_be_read_stops_the_register(self):
        """What the file names cannot be said, so no finding can be called open or entered."""
        eng, _ = self.recorded(3, {"static-analysis-summary.json": real("static-analysis-summary.json")})
        for text, said in (("{not json", "governance/suppressions.json is not JSON"),
                           ('{"tool": "slither"}', "governance/suppressions.json is not a list of entries")):
            with self.subTest(said=said):
                eng.write("governance/suppressions.json", text)
                with self.assertRaises(EvidenceError) as caught:
                    findings.register(eng.dir)
                self.assertIn(said, str(caught.exception))
        eng.write("governance/suppressions.json", [])
        eng.write("governance/EXCEPTIONS.json", "[1]")
        with self.assertRaises(EvidenceError) as caught:
            findings.register(eng.dir)
        self.assertIn("governance/EXCEPTIONS.json", str(caught.exception))

    def test_a_summary_or_a_report_without_its_lists_is_an_error_row(self):
        """Nothing found would be read where nothing could be read."""
        eng, run_id = self.recorded(3, {"static-analysis-summary.json": {"totals": {"total": 0}}})
        row, = [r for r in findings.register(eng.dir) if r["stage"] == 3]
        self.assertEqual((row["id"], row["status"], row["run_id"]), ("stage-3:evidence", "error", run_id))
        self.assertIn("does not list its findings", row["detail"])
        eng, run_id = self.recorded(9, {"mutation-report.json": {"killed": 1, "survived": 0}})
        row, = [r for r in findings.register(eng.dir) if r["stage"] == 9]
        self.assertIn("does not list its survivors", row["detail"])

    def test_pending_does_not_read_an_unreadable_summary_as_nothing_to_ratify(self):
        eng, _ = self.recorded(3, {"static-analysis-summary.json": {"totals": {}}})
        with self.assertRaises(EvidenceError) as caught:
            insights.pending_data("demo", repo_root=eng.dir.parents[1])
        self.assertIn("cannot be read, so what awaits ratification cannot be said", str(caught.exception))
        summary = {**real("static-analysis-summary.json"), "suppression_canonical_digests": ["deadbeef" * 8]}
        eng, _ = self.recorded(3, {"static-analysis-summary.json": summary})
        pending = insights.pending_data("demo", repo_root=eng.dir.parents[1])
        self.assertEqual((pending["unratified_suppression_digests"], pending["suppression_count"]),
                         (["deadbeefdead"], 1))

    def test_no_run_of_a_stage_lists_nothing(self):
        eng = Engagement(self.root / "empty")
        self.assertEqual(findings.register(eng.dir), [])
        self.assertEqual(findings.inbox(eng.dir), [])


class TheCommands(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def run_(self, argv: list[str], where: Path | None = None) -> tuple:
        """The command against engagements under `where` (its parent is the repository)."""
        said, errors = io.StringIO(), io.StringIO()
        where = where or self.root / "engagements"
        with mock.patch.object(eng_mod, "ENGAGEMENTS", where), \
                mock.patch.object(insights.spec, "REPO_ROOT", where.parent), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(errors):
            code = None
            try:
                main.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, said.getvalue(), errors.getvalue()

    def test_findings_and_register(self):
        case = Register("test_the_real_captures_read_whole")
        case.setUp()
        self.addCleanup(case.doCleanups)
        eng, _ = case.recorded(3, {"static-analysis-summary.json": real("static-analysis-summary.json")})
        eng.write("engagement.json", pinned(OLD))
        code, said, errors = self.run_(["findings", "--engagement", "demo"], eng.dir.parent)
        self.assertEqual((code, errors), (None, ""))
        self.assertEqual(len(said.splitlines()), 18)
        self.assertIn("[open   ] stage 3  high     slither:arbitrary-send-eth:src/Probe.sol:sends_eth", said)
        self.assertIn("seen " + OLD[:8], said)
        code, said, _ = self.run_(["findings", "--engagement", "demo", "--json"], eng.dir.parent)
        self.assertEqual(len(json.loads(said)), 18)
        code, said, _ = self.run_(["register", "--engagement", "demo"], eng.dir.parent)
        self.assertIn("the findings of demo, from its sealed runs:", said)
        self.assertEqual(len([l for l in said.splitlines() if l.startswith("[")]), 18)
        code, said, _ = self.run_(["register", "--engagement", "demo", "--json"], eng.dir.parent)
        self.assertEqual(sorted(json.loads(said)[0]), sorted(
            KEYS + ("tool", "entered", "core", "stage", "first_seen", "seen", "last_seen", "status",
                    "commit", "run_id")))

    def test_an_empty_inbox_and_an_unknown_engagement(self):
        Engagement(self.root)
        code, said, _ = self.run_(["findings", "--engagement", "demo"])
        self.assertIn("(inbox empty: nothing open in the engagement's latest sealed runs)", said)
        code, said, errors = self.run_(["register", "--engagement", "nope"])
        self.assertEqual((code, errors), (1, "!! engagement 'nope' not found (engagements/nope)\n"))
