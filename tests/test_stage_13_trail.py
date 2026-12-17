"""Stage 13's gate on the engagement's AiWrangler trail (D66): lib/hacvsp/acks.py, assess().

Every record is a real one of @kodr/aiwrangler 0.1.7 (tests/fixtures/aiwrangler-0.1.7/),
changed only where a test says so. The owner, 2026-12-16: "Deterministic only, and say so".
"""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

import support
import test_stage_13
from hacvsp import acks, ledger as ledger_mod, report, sig, signing
from support import Engagement, failed_ids
from test_acks import A, ACKED, B, BLOCKS, EGRESS_OFF, NOTICE, NOW, VACUOUS, changed, hash_of, lines, record

API_FAILED = "semantic battery failed (HTTP 503); deterministic findings only"  # the tool's own words


def git(eng: Engagement, *args: str) -> None:
    import os
    subprocess.run(["git", "-C", str(eng.dir), *args], check=True, capture_output=True,
                   env={**os.environ, **support.GIT_IDENTITY})


def latest(records: list[str]) -> dict:
    """The latest check record of a ledger."""
    return json.loads([line for line in records if json.loads(line).get("kind") == "check"][-1])


def listed_of(records: list[str]) -> dict:
    return support.trail_listed(records)


def content(path: str) -> str:
    return f"content of {path}\n"


def trail(root: Path, name: str, records: list[str], *, allowed: bool = False, config=False,
          agent_triage: bool = True, listed: dict | None = None, extra: dict | None = None,
          settled: bool = True, written: bool = True) -> Engagement:
    """An engagement carrying a trail: engagement.json with the client's permission and the
    triage decision, the ledger, a config of its own saying `config` (None for none), the
    files the latest check lists, everything else committed, and the export written."""
    eng = Engagement(root / name)
    eng.write("engagement.json", support.config(client={"allows_third_party_egress": allowed},
                                                 applicability={"agent_triage": agent_triage}))
    eng.write(acks.DEFAULT_LEDGER, "\n".join(records) + "\n")
    if config is not None:
        eng.write(acks.CONFIG, {"egress": {"semantic": config}})
    files = listed if listed is not None else support.trail_listed(records)
    eng.write_all(files)
    eng.write_all(extra or {})
    if settled:
        support.settle_trail(eng, leave=tuple(files))
    if written:
        acks.write(eng.dir, NOW)
    return eng


class Refusals:
    def refused(self, eng: Engagement) -> set[str]:
        return {check["id"] for check in acks.assess(eng.dir)["checks"] if not check["ok"]}

    def detail(self, eng: Engagement, id: str) -> str:
        return next(check["detail"] for check in acks.assess(eng.dir)["checks"] if check["id"] == id and not check["ok"])


class WhatPasses(support.FixtureCase, Refusals):
    def note(self, eng: Engagement) -> dict:
        return acks.assess(eng.dir)["note"]

    def test_a_clean_trail_passes_in_the_deterministic_regime_and_says_so(self):
        eng = trail(self.root, "det", lines(EGRESS_OFF), config=False)
        self.assertEqual(self.refused(eng), set())
        note = self.note(eng)
        self.assertEqual((note["regime"], note["present"], note["agent_triage"]), ("deterministic", True, True))
        self.assertEqual(note["digest"], sig.digest_file(eng.path(signing.ACKS)))
        self.assertEqual(note["statement"],
                         "The agent's triage was checked by AiWrangler's deterministic gates only: the client "
                         "did not allow third-party egress, so its semantic battery did not run. The latest check "
                         f"({latest(lines(EGRESS_OFF))['ts']}) listed 2 file(s) and raised no finding.")

    def test_a_clean_trail_passes_in_the_semantic_regime_and_says_so(self):
        eng = trail(self.root, "sem", [B[12]], allowed=True, config=True)  # pass, 6 files, 6 examined
        self.assertEqual(self.refused(eng), set())
        note = self.note(eng)
        self.assertEqual(note["regime"], "semantic")
        self.assertEqual(note["statement"],
                         "The agent's triage was checked by AiWrangler's deterministic gates and semantic "
                         "battery: the client allowed third-party egress. The latest check "
                         f"({latest([B[12]])['ts']}) examined 6 file(s) and raised no finding.")

    def test_an_acknowledged_finding_passes_in_the_semantic_regime_and_says_so(self):
        eng = trail(self.root, "acked", lines(ACKED), allowed=True, config=True)
        self.assertEqual(self.refused(eng), set())
        self.assertIn("examined 1 file(s) and carries 1 finding(s), each acknowledged, and none open",
                      self.note(eng)["statement"])

    def test_what_the_pipeline_writes_may_be_uncommitted(self):
        eng = trail(self.root, "pipeline", lines(EGRESS_OFF), config=False)
        eng.write_all({"artifacts/runs/r1/RUN.json": {}, "artifacts/ACCESS_CONTROL_MATRIX.json": {},
                       "signatures/signoff.sig": "sig\n", "GATE_LEDGER.json": {},
                       "review/AUDIT_REPORT.draft.md": "draft\n", "logs/stage-01.log": "log\n"})
        (eng.dir / ".aiwrangler" / "diffs").mkdir(parents=True, exist_ok=True)
        (eng.dir / ".aiwrangler" / "diffs" / "d.txt").write_text("diff\n")
        (eng.dir / "work" / "w").mkdir(parents=True, exist_ok=True)
        self.assertEqual(self.refused(eng), set())

    def test_a_listed_file_the_pipeline_writes_does_not_break_the_seal(self):
        """A real engagement's check listed review/aiwrangler-acks.json, uncommitted at the
        time. Writing the export again changed it, and the seal refused every export."""
        export_itself = changed(EGRESS_OFF, 0, files=record(EGRESS_OFF, 0)["files"]
                                + [{"repo": "(super)", "path": signing.ACKS, "added": 1, "removed": 0},
                                   {"repo": "(super)", "path": "GATE_LEDGER.json", "added": 1, "removed": 0}])
        eng = trail(self.root, "self-sealed", [export_itself], config=False, extra={"GATE_LEDGER.json": "{}"})
        self.assertEqual(self.refused(eng), set())
        eng.write("GATE_LEDGER.json", '{"verdicts": []}')  # Stage 13's own verdict, recorded later
        self.assertEqual(self.refused(eng), set())

    def test_the_waiver(self):
        eng = trail(self.root, "waived", lines(NOTICE), config=False, agent_triage=False)  # no check at all
        self.assertEqual(self.refused(eng), set())
        note = self.note(eng)
        self.assertEqual((note["regime"], note["agent_triage"]), ("waived", False))
        self.assertEqual(note["statement"],
                         "The agent's triage was not checked: engagement.json records applicability.agent_triage "
                         "false. No AiWrangler check was judged for this sign-off.")

    def test_the_waiver_covers_the_rule_and_nothing_else(self):
        """Waived, the trail is not judged; the export is still required and still the ledger's."""
        eng = trail(self.root, "waived-bad-trail", [B[6]], config=True, agent_triage=False)  # a block finding, egress on
        self.assertEqual(self.refused(eng), set())
        eng.write(signing.ACKS, {"agent_triage": False})
        self.assertEqual(self.refused(eng), {"aiwrangler.acks.derivation"})
        eng = trail(self.root, "waived-absent", lines(NOTICE), config=False, agent_triage=False, written=False)
        self.assertEqual(self.refused(eng), {"aiwrangler.acks"})


class WhatIsRefused(support.FixtureCase, Refusals):
    OFF = dict(config=False)  # the client has not allowed egress
    ON = dict(allowed=True, config=True)  # the client has

    def test_no_export(self):
        eng = trail(self.root, "absent", lines(EGRESS_OFF), written=False, **self.OFF)
        self.assertEqual(self.refused(eng), {"aiwrangler.acks"})
        self.assertIn("`hacvsp acks --engagement <slug>`", self.detail(eng, "aiwrangler.acks"))

    def test_an_export_that_is_not_json_or_not_an_object(self):
        for text, id in (("{not json", "aiwrangler.acks.shape"), ("[1, 2]", "aiwrangler.acks.shape")):
            with self.subTest(text=text):
                eng = trail(self.root, "shape", lines(EGRESS_OFF), **self.OFF)
                eng.write(signing.ACKS, text)
                self.assertEqual(self.refused(eng), {id})

    def test_an_export_altered_and_one_gone_stale(self):
        eng = trail(self.root, "altered", lines(EGRESS_OFF), **self.OFF)
        doc = json.loads(eng.path(signing.ACKS).read_text())
        eng.write(signing.ACKS, {**doc, "open": {"block": 0, "review": 0, "human": 0}, "agent_triage": False})
        self.assertEqual(self.refused(eng), {"aiwrangler.acks.derivation"})
        self.assertIn("agent_triage", self.detail(eng, "aiwrangler.acks.derivation"))
        eng = trail(self.root, "stale", lines(EGRESS_OFF), **self.OFF)
        with eng.path(acks.DEFAULT_LEDGER).open("a") as ledger:
            ledger.write(lines(EGRESS_OFF)[0] + "\n")  # a check ran after the export
        self.assertEqual(self.refused(eng), {"aiwrangler.acks.derivation"})
        eng = trail(self.root, "undated", lines(EGRESS_OFF), **self.OFF)
        doc = json.loads(eng.path(signing.ACKS).read_text())
        eng.write(signing.ACKS, {k: v for k, v in doc.items() if k != "exported"})
        self.assertEqual(self.refused(eng), {"aiwrangler.acks.derivation"})

    def test_a_ledger_that_cannot_be_read_after_the_export(self):
        eng = trail(self.root, "ledger", lines(EGRESS_OFF), **self.OFF)
        with eng.path(acks.DEFAULT_LEDGER).open("a") as ledger:
            ledger.write("{not json\n")
        self.assertEqual(self.refused(eng), {"aiwrangler.ledger"})
        self.assertIn(f"{acks.DEFAULT_LEDGER} line 2: is not JSON", self.detail(eng, "aiwrangler.ledger"))

    def test_no_check_in_the_ledger(self):
        eng = trail(self.root, "no-check", lines(NOTICE), **self.OFF)
        self.assertEqual(self.refused(eng), {"aiwrangler.reference"})
        self.assertIn("Run wrangler_check on the engagement's work", self.detail(eng, "aiwrangler.reference"))

    def test_a_check_on_a_clean_tree(self):
        eng = trail(self.root, "clean", [B[1]], **self.OFF)  # pass, no file, "no dirty files in any tracked repo"
        self.assertEqual(self.refused(eng), {"aiwrangler.reference.files", "aiwrangler.reference.degraded"})
        self.assertIn("lists no file: a check on a clean tree verifies nothing",
                      self.detail(eng, "aiwrangler.reference.files"))

    def test_a_check_at_the_tool_s_file_cap(self):
        capped = changed(BLOCKS, 12, files=[record(BLOCKS, 12)["files"][0]] * acks.FILES_CAP)
        eng = trail(self.root, "capped", [capped], **self.ON)
        self.assertEqual(self.refused(eng), {"aiwrangler.reference.files"})
        self.assertIn(f"lists {acks.FILES_CAP} files, where the tool stops its list",
                      self.detail(eng, "aiwrangler.reference.files"))

    def test_degraded_for_any_reason_but_egress_off(self):
        """The tool degrades a check for three reasons (its source, 0.1.7): egress off, an
        API failure, a vacuous run. Only the first is the deterministic regime."""
        api = changed(VACUOUS, 0, reasons=[API_FAILED], examinedFiles=3)
        eng = trail(self.root, "api", [api], **self.OFF)
        self.assertEqual(self.refused(eng), {"aiwrangler.reference.degraded", "aiwrangler.reference.examined"})
        self.assertIn(f"the latest check is degraded, reasons: {API_FAILED}",
                      self.detail(eng, "aiwrangler.reference.degraded"))
        vacuous = trail(self.root, "vacuous", lines(VACUOUS), **self.OFF)  # the real one: degraded, 0 examined
        self.assertEqual(self.refused(vacuous), {"aiwrangler.reference.degraded"})
        self.assertIn("the latest check is degraded, reasons: vacuous check: the semantic battery examined 0",
                      self.detail(vacuous, "aiwrangler.reference.degraded"))
        other = changed(EGRESS_OFF, 0, reasons=["semantic battery unavailable (no key); deterministic findings only"])
        self.assertEqual(self.refused(trail(self.root, "other", [other], **self.OFF)),
                         {"aiwrangler.reference.degraded"})
        passed = changed(EGRESS_OFF, 0, action="pass", examinedFiles=2, reasons=[])  # says it ran: it may not
        self.assertEqual(self.refused(trail(self.root, "ran", [passed], **self.OFF)),
                         {"aiwrangler.reference.degraded", "aiwrangler.reference.examined"})

    def test_any_finding_without_egress(self):
        for name, line in (("block", B[6]), ("review", B[2]), ("human", B[20])):
            with self.subTest(name=name):
                eng = trail(self.root, f"det-{name}", [line], **self.OFF)
                self.assertEqual(self.refused(eng),
                                 {"aiwrangler.reference.degraded", "aiwrangler.reference.examined",
                                  "aiwrangler.findings"})
                self.assertIn("with egress off none of any severity is accepted", self.detail(eng, "aiwrangler.findings"))
        degraded = changed(BLOCKS, 6, action="degraded", examinedFiles=None, reasons=[acks.EGRESS_OFF])
        self.assertEqual(self.refused(trail(self.root, "degraded-block", [degraded], **self.OFF)),
                         {"aiwrangler.findings"})  # degradation is about what ran, not what was found

    def test_an_open_finding_with_egress(self):
        eng = trail(self.root, "review", [B[2]], **self.ON)
        self.assertEqual(self.refused(eng), {"aiwrangler.open"})
        self.assertIn("open on the latest check after the acknowledgements: review 1, human 0: RULE-5 (review, open)",
                      self.detail(eng, "aiwrangler.open"))
        self.assertEqual(self.refused(trail(self.root, "block", [B[6]], **self.ON)), {"aiwrangler.findings"})
        self.assertIn("A block finding is never acknowledged", self.detail(trail(self.root, "block", [B[6]], **self.ON),
                                                                               "aiwrangler.findings"))

    def test_an_acknowledgement_on_another_hash_or_superseded(self):
        eng = trail(self.root, "older", [A[4], A[1]], **self.ON)  # the check is on A[4]'s hash, the ack on A[0]'s
        self.assertNotEqual(hash_of(A[4]), hash_of(A[1]))
        self.assertEqual(self.refused(eng), {"aiwrangler.open"})
        ellipsis = changed(BLOCKS, 9, diffHash=hash_of(A[4]))
        self.assertEqual(self.refused(trail(self.root, "superseded", [A[4], A[5], ellipsis], **self.ON)),
                         {"aiwrangler.open"})

    def test_degraded_or_vacuous_with_egress(self):
        eng = trail(self.root, "sem-vacuous", lines(VACUOUS), **self.ON)
        self.assertEqual(self.refused(eng), {"aiwrangler.reference.degraded", "aiwrangler.reference.examined"})
        none = changed(BLOCKS, 12, examinedFiles=0)
        self.assertEqual(self.refused(trail(self.root, "none", [none], **self.ON)),
                         {"aiwrangler.reference.examined"})

    def test_a_check_run_with_runtime_overrides(self):
        eng = trail(self.root, "overrides", [changed(BLOCKS, 12, overridesActive=True)], **self.ON)
        self.assertEqual(self.refused(eng), {"aiwrangler.reference.overrides"})

    def test_a_config_that_is_missing_or_disagrees_with_the_client(self):
        eng = trail(self.root, "none", lines(EGRESS_OFF), config=None)
        self.assertEqual(self.refused(eng), {"aiwrangler.config"})
        self.assertIn("`hacvsp corpus --engagement <slug>` writes one", self.detail(eng, "aiwrangler.config"))
        eng = trail(self.root, "on", lines(EGRESS_OFF), config=True)  # egress on, the client silent
        self.assertEqual(self.refused(eng), {"aiwrangler.config"})
        self.assertIn("has egress on and engagement.json says the client did not allow it",
                      self.detail(eng, "aiwrangler.config"))
        eng = trail(self.root, "off", [B[12]], allowed=True, config=False)
        self.assertEqual(self.refused(eng), {"aiwrangler.config"})
        self.assertIn("has egress off and engagement.json says the client allowed it",
                      self.detail(eng, "aiwrangler.config"))
    def test_a_listed_file_changed_or_gone_since_the_export(self):
        eng = trail(self.root, "changed", lines(EGRESS_OFF), **self.OFF)
        eng.write("review/triage.md", "edited after the export\n")
        self.assertEqual(self.refused(eng), {"aiwrangler.seal"})
        self.assertIn("changed or went: review/triage.md", self.detail(eng, "aiwrangler.seal"))
        eng.write("intake.md", "edited too\n")
        self.assertIn("changed or went: intake.md, review/triage.md", self.detail(eng, "aiwrangler.seal"))
        eng.path("intake.md").unlink()
        self.assertEqual(self.refused(eng), {"aiwrangler.seal"})
        self.assertIn("changed or went: intake.md, review/triage.md", self.detail(eng, "aiwrangler.seal"))
        acks.write(eng.dir, NOW)  # written again after the change: the seal is of what stands
        self.assertEqual(self.refused(eng), set())

    def test_an_uncommitted_file_the_check_did_not_list(self):
        eng = trail(self.root, "stray", lines(EGRESS_OFF), **self.OFF)
        eng.write("review/NOTES.md", "written after the check\n")
        self.assertEqual(self.refused(eng), {"aiwrangler.uncommitted"})
        self.assertIn("1 uncommitted file(s) that the latest check did not list and the pipeline did not "
                      "write: review/NOTES.md", self.detail(eng, "aiwrangler.uncommitted"))
        git(eng, "add", "-A")
        git(eng, "commit", "-q", "-m", "committed, so the check's list no longer needs it")
        self.assertEqual(self.refused(eng), set())
        for n in range(9):  # eight are named, and the count says there are more
            eng.write(f"review/extra-{n}.md", "x\n")
        self.assertIn("9 uncommitted file(s)", self.detail(eng, "aiwrangler.uncommitted"))
        self.assertIn(", ...", self.detail(eng, "aiwrangler.uncommitted"))

    def test_an_uncommitted_secret_is_refused_by_name(self):
        eng = trail(self.root, "secret", lines(EGRESS_OFF), **self.OFF)
        eng.write(".env", "HACVSP_FORK_RPC=https://example.invalid\n")
        self.assertEqual(self.refused(eng), {"aiwrangler.uncommitted"})
        self.assertIn(" .env", self.detail(eng, "aiwrangler.uncommitted"))

    def test_not_a_repository_of_the_engagement_s_own(self):
        eng = trail(self.root, "bare", lines(EGRESS_OFF), **self.OFF)
        shutil.rmtree(eng.dir / ".git")
        self.assertEqual(self.refused(eng), {"aiwrangler.repository"})
        self.assertIn("is not a git repository of its own", self.detail(eng, "aiwrangler.repository"))
        # Inside another repository the engagement would read clean: engagements/ is ignored there.
        outer = self.root / "outer"
        outer.mkdir()
        subprocess.run(["git", "-C", str(outer), "init", "-q", "-b", "main"], check=True, capture_output=True)
        (outer / ".gitignore").write_text("engagements/\n")
        inside = trail(outer, "inside", lines(EGRESS_OFF), settled=False, **self.OFF)
        self.assertFalse((inside.dir / ".git").exists())
        self.assertEqual(self.refused(inside), {"aiwrangler.repository"})
        self.assertIn(f"its top level is {outer}", self.detail(inside, "aiwrangler.repository"))


class ThroughTheGate(unittest.TestCase):
    """The rule through Stage 13's own evaluator: the verdict's details, the sign-off and
    the report draft. On the commit before, an absent export was a warning and any export
    at all passed."""

    def evaluator(self) -> test_stage_13.Stage13Evaluator:
        case = test_stage_13.Stage13Evaluator("test_valid_docs_matrix_and_signoff_is_go_on_a_passing_trail")
        case.setUp()
        self.addCleanup(case.tearDown)
        return case

    def test_the_verdict_and_the_report_say_the_triage_was_checked_by_the_deterministic_gates_only(self):
        case = self.evaluator()
        eng, cast = case._signed_eng("said")
        verdict = case._eval(eng, cast)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        said = verdict.details["aiwrangler_acks"]
        self.assertEqual(said["regime"], "deterministic")
        self.assertTrue(said["statement"].startswith(
            "The agent's triage was checked by AiWrangler's deterministic gates only: the client did not allow "
            "third-party egress, so its semantic battery did not run."))
        ledger_mod.append(eng.dir, ledger_mod.build_record(eng.dir, 13, verdict.to_dict()))
        draft = report.render_draft(eng.dir).read_text()
        self.assertIn("## The agent's triage\n\n" + said["statement"] + "\n", draft)
        self.assertIn("| 13 | expert_threat_model_and_frontier_review | release_gate_tier | GO |", draft)

    def test_the_semantic_regime_through_the_gate(self):
        case = self.evaluator()
        eng, cast = case._signed_eng("semantic", trail=([B[12]], True, True))
        verdict = case._eval(eng, cast)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        said = verdict.details["aiwrangler_acks"]
        self.assertEqual(said["regime"], "semantic")
        self.assertIn("deterministic gates and semantic battery: the client allowed third-party egress", said["statement"])
        self.assertIn("examined 6 file(s) and raised no finding", said["statement"])
        ledger_mod.append(eng.dir, ledger_mod.build_record(eng.dir, 13, verdict.to_dict()))
        self.assertIn("## The agent's triage\n\n" + said["statement"], report.render_draft(eng.dir).read_text())

    def test_the_waiver_through_the_gate(self):
        case = self.evaluator()
        eng, cast = case._signed_eng("waived", trail=(lines(NOTICE), False, False), agent_triage=False)
        verdict = case._eval(eng, cast)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        said = verdict.details["aiwrangler_acks"]
        self.assertEqual((said["regime"], said["agent_triage"]), ("waived", False))
        self.assertTrue(said["statement"].startswith("The agent's triage was not checked: engagement.json records "
                                                     "applicability.agent_triage false."))
        # The sign-off binds that: the export it signs says the waiver.
        payload = json.loads(eng.path("signatures/signoff.eip712.json").read_text())
        self.assertEqual(payload["message"]["aiwranglerAcks"], sig.digest_file(eng.path(signing.ACKS)))
        self.assertIs(json.loads(eng.path(signing.ACKS).read_text())["agent_triage"], False)

    def test_a_refused_trail_is_no_go_and_says_why(self):
        case = self.evaluator()
        eng, cast = case._signed_eng("stray")
        eng.write("review/NOTES.md", "written after the check\n")
        verdict = case._eval(eng, cast)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("aiwrangler.uncommitted", failed_ids(verdict))
        self.assertTrue(verdict.details["aiwrangler_acks"]["statement"].startswith(
            "The agent's triage did not pass Stage 13's check: 1 uncommitted file(s)"))
        ledger_mod.append(eng.dir, ledger_mod.build_record(eng.dir, 13, verdict.to_dict()))
        self.assertIn("## The agent's triage\n\n" + verdict.details["aiwrangler_acks"]["statement"],
                      report.render_draft(eng.dir).read_text())

    def test_the_report_says_nothing_of_a_triage_that_was_never_judged(self):
        case = self.evaluator()
        eng, _ = case._signed_eng("unjudged")
        self.assertNotIn("The agent's triage", report.render_draft(eng.dir).read_text())
