"""One renderer for the audit report: the published `AUDIT_REPORT.md` and the draft that
`hacvsp report` writes are the same report under different titles. The published report
names its signature and states no status; `hacvsp report` prints what the ledger records
of the bundle."""
import contextlib
import io
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import engagement as eng_mod, ledger as ledger_mod, main, report, signing, spec
from test_stage_14 import attest_tool

COMMIT = support.COMMIT
FIRST_SECTION = "## Executive Summary & Target Commit"
SAID = ("The agent's triage was checked by AiWrangler's deterministic gates only: the client "
        "did not allow third-party egress, so its semantic battery did not run.")


def _verdict(eng, stage, decision, *, run_id=None, failures=(), details=None):
    ledger_mod.append(eng.dir, ledger_mod.build_record(
        eng.dir, stage, {"decision": decision, "run_id": run_id or f"r{stage}", "details": details or {},
                         "failures": list(failures), "warnings": []},
        run_meta={"run_id": run_id or f"r{stage}", "target": {"commit": eng.commit}}))


class OneRenderer(support.FixtureCase):
    def _engagement(self, label: str) -> support.Engagement:
        """An engagement with two stages judged, one of them failing; a Stage 13 verdict
        that carries the triage statement; a suppression and an exception; and the files
        Stage 14's bundle names."""
        eng = support.Engagement(self.root / label)
        _verdict(eng, 3, "GO")
        _verdict(eng, 9, "NO_GO", failures=["mutation.kill_rate: 80.0% is under SPEC's 90%"])
        _verdict(eng, 13, "GO", details={"aiwrangler_acks": {"statement": SAID, "regime": "deterministic"}})
        eng.write("governance/suppressions.json", [
            {"tool": "slither", "finding_id": "reentrancy-no-eth", "file": "src/V.sol", "line_range": "10-20",
             "justification": "guarded", "reviewer": "anvil0", "commit": COMMIT}])
        eng.write("governance/EXCEPTIONS.json", [
            {"kind": "coverage", "tool": "forge", "finding_id": "branch", "file": "src/V.sol",
             "function": "withdraw", "justification": "reached only on mainnet", "reviewer": "anvil0",
             "commit": COMMIT}])
        report_file, _, required = signing.stage14_spec()
        for rel in required:
            if rel not in (report_file, signing.PROVENANCE, signing.BUNDLE_MANIFEST) \
                    and not rel.startswith("signatures/"):
                eng.write(rel, {"ok": True})
        return eng

    def _body(self, text: str) -> str:
        return FIRST_SECTION + text.partition(FIRST_SECTION)[2]

    def test_the_draft_and_the_final_are_one_report(self):
        """Until 2026-12-18 two renderers wrote them, each with its own tables."""
        eng = self._engagement("one")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(attest_tool.assemble(eng.dir), 0)
        final = (eng.dir / "AUDIT_REPORT.md").read_text()
        draft = report.render_draft(eng.dir).read_text()
        self.assertEqual(self._body(final), self._body(draft))
        self.assertEqual(final, report.final(eng.dir))

    def test_the_published_report_names_its_signature_and_states_no_status(self):
        """It is written before the signature exists, so it cannot say whether the bundle
        is signed. Until 2026-12-18 it said UNSIGNED for ever, signed or not."""
        eng = self._engagement("final")
        final = report.final(eng.dir)
        lines = final.splitlines()
        self.assertEqual(lines[0], "# AUDIT_REPORT.md")
        self.assertIn(f"commit `{COMMIT}`", lines[2])
        self.assertIn("signature: `signatures/bundle-attestation.sig`, verified by `hacvsp gate 14` "
                      "against `review/REVIEWERS.json`", lines[2])
        for status in ("UNSIGNED", "SIGNED", "not signed"):
            self.assertNotIn(status, final)
        for section in ("## Executive Summary & Target Commit",
                        "## Verification Methodology & Stage-by-Stage Results",
                        "## Active Suppressions & Exceptions Inventory", "## Coverage Exceptions Audit",
                        "## On-Chain Deployment & Bytecode Verification Mapping"):
            self.assertIn(section, final)

    def test_the_draft_says_it_is_an_unsigned_draft(self):
        eng = self._engagement("draft")
        out = report.render_draft(eng.dir)
        self.assertEqual(out, eng.dir / "review" / "AUDIT_REPORT.draft.md")
        lines = out.read_text().splitlines()
        self.assertEqual(lines[0], f"# AUDIT_REPORT.md (UNSIGNED DRAFT | commit `{COMMIT}`)")
        self.assertIn("UNSIGNED DRAFT, rendered by `hacvsp report` from the ledger", lines[2])
        self.assertNotIn("Sourcify", "\n".join(lines))  # the old draft promised it; nothing runs it

    def test_a_failing_stage_shows_why_in_both(self):
        """The old final showed a stage's verdict and nothing of its failure."""
        eng = self._engagement("why")
        final, draft = report.final(eng.dir), report.draft(eng.dir)
        for text in (final, draft):
            self.assertRegex(text, r"\| 9 \| mutation_testing \| release_gate_tier \| NO_GO \| "
                                    r"mutation\.kill_rate: 80\.0% is under SPEC's 90% \|")
        self.assertIn("## The agent's triage\n\n" + SAID + "\n", final)
        self.assertIn(self._body(final), self._body(draft))

    def test_a_field_an_entry_leaves_out_is_shown_as_left_out(self):
        """Not as `?`, which reads like a value: the inventory says the entry names no
        commit, and the gates refuse such an entry when they read it."""
        eng = support.Engagement(self.root / "none-field")
        eng.write("governance/suppressions.json", [
            {"tool": "slither", "finding_id": "reentrancy-no-eth", "file": "src/V.sol"}])
        self.assertIn("| slither | reentrancy-no-eth | src/V.sol:_no line_range_ | _no justification_ "
                      "| _no reviewer_ | _no commit_ |", report.final(eng.dir))

    def test_an_absent_file_and_an_empty_one_are_told_apart(self):
        """No suppressions file is not the same fact as an empty one, and the table says
        which it saw."""
        absent = support.Engagement(self.root / "absent")
        self.assertIn("| _no suppressions file: neither governance/suppressions.json nor",
                      report.final(absent.dir))
        self.assertIn("_No exceptions._", report.final(absent.dir))
        empty = support.Engagement(self.root / "empty")
        empty.write("governance/suppressions.json", [])
        self.assertIn("| _none_ | | | | | |", report.final(empty.dir))
        self.assertNotIn("no suppressions file", report.final(empty.dir))

    def test_the_counts_come_from_the_ledger_and_governance(self):
        eng = self._engagement("counts")
        final = report.final(eng.dir)
        self.assertIn("| Stages GO | 2 |", final)
        self.assertIn("| Stages NO_GO | 1 |", final)
        self.assertIn(f"| Stages PENDING | {len(spec.stages()) - 3} |", final)
        self.assertIn("| Governance suppressions | 1 |", final)
        self.assertIn("| Governance exceptions | 1 |", final)
        self.assertIn("| slither | reentrancy-no-eth | src/V.sol:10-20 | guarded | anvil0 |", final)
        self.assertIn("| coverage | forge | branch | src/V.sol | withdraw | reached only on mainnet | anvil0 |", final)


class TheBundleStatus(support.FixtureCase):
    def _said(self, eng: support.Engagement) -> str:
        said = io.StringIO()
        with mock.patch.object(eng_mod, "ENGAGEMENTS", eng.dir.parent), contextlib.redirect_stdout(said):
            main.main(["report", "--engagement", "demo"])
        return said.getvalue()

    def test_no_verdict_says_the_bundle_has_not_been_judged(self):
        eng = support.Engagement(self.root / "none")
        said = self._said(eng)
        self.assertIn(f"==> draft rendered: {eng.dir / report.DRAFT_REL}", said)
        self.assertIn("bundle: no Stage 14 verdict in the ledger: the bundle has not been assembled and judged.",
                      said)
        self.assertIn("to judge the bundle as it stands now: hacvsp gate 14 --engagement demo", said)

    def test_a_go_verdict_says_the_gate_verified_the_signature_in_that_run(self):
        eng = support.Engagement(self.root / "go")
        _verdict(eng, 14, "GO", run_id="r14-go")
        timestamp = ledger_mod.latest(ledger_mod.load(eng.dir), 14)["timestamp"]
        self.assertIn(f"bundle: Stage 14's latest verdict is GO (run r14-go, {timestamp}): the gate verified "
                      "the bundle's signature in that run.", self._said(eng))

    def test_any_other_verdict_says_the_signature_is_not_verified(self):
        for decision in ("NO_GO", "DRY_RUN"):
            with self.subTest(decision=decision):
                eng = support.Engagement(self.root / decision.lower())
                _verdict(eng, 14, decision)
                self.assertIn(f"bundle: Stage 14's latest verdict is {decision} (run r14,", self._said(eng))
                self.assertIn("): the bundle's signature is not verified.", self._said(eng))


if __name__ == "__main__":
    unittest.main()
