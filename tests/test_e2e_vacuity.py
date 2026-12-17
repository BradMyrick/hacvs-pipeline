"""tests/e2e_vacuity.py: the record it writes, its refusals, and Stage 12's reading of it.

The owner, 2026-12-16: "we should have a test report that passes this for e2e testing. maybe
a special one written in that can always be used to verify", and "I'm not asking for synthetic
real reports to ever pass". Stage 13's refusal of the record is tested where that gate's tests
are, in tests/test_stage_13.py.
"""
import contextlib
import hashlib
import io
import re
import unittest
from pathlib import Path
from unittest import mock

import e2e_vacuity
import support
from hacvsp import ledger
from hacvsp.gates import stage_12, stage_13
from support import Engagement, evaluate, failed_ids
from test_gates import VACUITY_DOC_12, forge_text, stage12_files, stage12_tools

STAGE = 12
ROOT = Path(__file__).resolve().parents[1]
KONTROL = ROOT / "tests" / "fixtures" / "kontrol-1.0.255"
HOLDS, BREAKS = "test_Proof_setThenRead", "test_Proof_staysBelow100"
WRITTEN = "2026-12-16T00:00:00Z"


def text(name: str) -> str:
    return (KONTROL / name).read_text()


# The two-proof corpus of tests/fixtures/kontrol-1.0.255, where one proof fails, and where
# the one selected fails: the real logs, as tests/test_stage_12.py reads them.
ONE_FAILS = {"out/build-info/probe.json": forge_text("build-info-proofs-two.json"),
             "kontrol-prove.log": text("prove-two.log"), "kontrol-prove.err": text("prove-two.err"),
             "kontrol-list.txt": text("list-two.txt")}
NONE_PASSES = {"out/build-info/probe.json": forge_text("build-info-proofs-two.json"),
               "kontrol-prove.log": text("prove-breaks.log"), "kontrol-prove.err": text("prove-two.err"),
               "kontrol-list.txt": text("list-breaks.txt")}


def recorded(eng, run_id):
    """Evaluate a run and write its verdict into the engagement's ledger, as the CLI does."""
    verdict = evaluate(eng, STAGE, run_id)
    ledger.append(eng.dir, ledger.build_record(eng.dir, STAGE, verdict.to_dict()))
    return verdict


class TheRecord(unittest.TestCase):
    def test_it_begins_with_the_marker_and_names_each_proof_as_a_whole_word(self):
        """Stage 12's gate looks for each name as a whole word, which is what these are."""
        names = [HOLDS, "test_Proof_deployAndSet"]
        text = e2e_vacuity.record("demo", "20261216T000000Z-s12-abcdef", names, WRITTEN)
        self.assertTrue(text.startswith(stage_13.SYNTHETIC_VACUITY + "\n"))
        for name in names:
            with self.subTest(name=name):
                self.assertIsNotNone(re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", text))
        self.assertIn("# Kontrol vacuity record, synthetic", text)
        self.assertIn("It is not an audit document, and it claims nothing about any proof.", text)
        self.assertIn("Stage 13's gate refuses this one", text)
        self.assertIn("Engagement: demo", text)
        self.assertIn("Run: 20261216T000000Z-s12-abcdef", text)


class TheTool(support.FixtureCase):
    def stage12(self, files=None, prove_exit=0, **engagement):
        return self.build(STAGE, {**stage12_files(), **(files or {})},
                          tools=[dict(t) for t in stage12_tools(prove_exit)], **engagement)

    def test_without_a_record_the_stage_fails_on_one_check_and_after_the_tool_it_passes(self):
        eng, run_id = self.stage12()
        before = recorded(eng, run_id)
        self.assertEqual((before.decision(), failed_ids(before)),
                         ("NO_GO", {"file:review/KONTROL_VACUITY.md"}))
        self.assertEqual(e2e_vacuity.write(eng.dir, written=WRITTEN), [HOLDS])
        after = evaluate(eng, STAGE, run_id)
        self.assertEqual(after.decision(), "GO", after.failures)
        written = (eng.dir / stage_12.VACUITY_DOC).read_bytes()
        self.assertTrue(written.startswith(stage_13.SYNTHETIC_VACUITY.encode()))
        self.assertEqual(after.details["vacuity_doc"],
                         {"path": "review/KONTROL_VACUITY.md",
                          "sha256": hashlib.sha256(written).hexdigest(), "bytes": len(written)})

    def test_it_names_exactly_the_proofs_the_verdict_passed(self):
        eng, run_id = self.stage12(ONE_FAILS, prove_exit=1)
        recorded(eng, run_id)
        self.assertEqual(e2e_vacuity.write(eng.dir, written=WRITTEN), [HOLDS])
        self.assertNotIn(BREAKS, (eng.dir / stage_12.VACUITY_DOC).read_text())

    def test_it_reads_the_latest_verdict(self):
        eng, run_id = self.stage12(NONE_PASSES, prove_exit=1)
        recorded(eng, run_id)
        with self.assertRaisesRegex(SystemExit, "passed no proof"):
            e2e_vacuity.write(eng.dir, written=WRITTEN)
        later = eng.run(STAGE, stage12_files(), [dict(t) for t in stage12_tools()])
        recorded(eng, later)
        self.assertEqual(e2e_vacuity.write(eng.dir, written=WRITTEN), [HOLDS])
        self.assertIn(f"Run: {later}", (eng.dir / stage_12.VACUITY_DOC).read_text())

    def test_it_refuses_where_there_is_no_engagement(self):
        with self.assertRaisesRegex(SystemExit, "is not an engagement"):
            e2e_vacuity.write(self.root / "nowhere")
        self.assertFalse((self.root / "nowhere").exists())

    def test_it_refuses_where_the_ledger_holds_no_stage_12_verdict(self):
        eng = Engagement(self.root / "fresh")
        with self.assertRaisesRegex(SystemExit, "holds no Stage 12 verdict"):
            e2e_vacuity.write(eng.dir)
        self.assertFalse((eng.dir / stage_12.VACUITY_DOC).exists())

    def test_it_refuses_where_no_proof_passed(self):
        eng, run_id = self.stage12(NONE_PASSES, prove_exit=1)
        verdict = recorded(eng, run_id)
        self.assertEqual(verdict.details["kontrol"]["passed"], [])
        with self.assertRaisesRegex(SystemExit, "passed no proof"):
            e2e_vacuity.write(eng.dir, written=WRITTEN)
        self.assertFalse((eng.dir / stage_12.VACUITY_DOC).exists())

    def test_it_never_replaces_a_record(self):
        """One that is there may be the auditor's."""
        eng, run_id = self.stage12(**{"review/KONTROL_VACUITY.md": VACUITY_DOC_12})
        recorded(eng, run_id)
        before = (eng.dir / stage_12.VACUITY_DOC).read_bytes()
        with self.assertRaisesRegex(SystemExit, "exists"):
            e2e_vacuity.write(eng.dir, written=WRITTEN)
        self.assertEqual((eng.dir / stage_12.VACUITY_DOC).read_bytes(), before)
        self.assertNotIn(stage_13.SYNTHETIC_VACUITY.encode(), before)

    def test_its_command_line_names_what_it_wrote_and_how_to_re_evaluate(self):
        eng, run_id = self.stage12()
        recorded(eng, run_id)
        out = io.StringIO()
        with mock.patch.object(e2e_vacuity.eng_mod, "ENGAGEMENTS", eng.dir.parent), \
                contextlib.redirect_stdout(out):
            self.assertEqual(e2e_vacuity.main(["demo"]), 0)
        self.assertIn("naming 1: test_Proof_setThenRead", out.getvalue())
        self.assertIn("./bin/hacvsp gate 12 --engagement demo", out.getvalue())
        with self.assertRaisesRegex(SystemExit, "not found"):
            e2e_vacuity.main(["no-such-engagement"])


if __name__ == "__main__":
    unittest.main()
