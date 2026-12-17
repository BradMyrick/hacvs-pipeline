"""Stage 13 gate evaluator: review documents, mandatory sections, access matrix,
governance ratification, aiwranglerAcks, and EIP-712 wallet sign-off."""
import json
import os
import stat
import unittest
from pathlib import Path
from unittest import mock

import e2e_vacuity
import support
from hacvsp import evidence as ev, governance, ledger, sig, signing
from support import COMMIT, TOOLCHAIN, Engagement, evaluate, failed_ids
from test_gates import (ACCESS_MATRIX_13, SIGNOFF_DOC_13, SPEC_AUDIT_13, THREAT_MODEL_13, stage12_files,
                        stage12_tools, stage13_eng)
from test_sig import ANVIL, FakeCast, SIGNATURE, registry_file
from test_signing import FORWARD, REAL_CAST

STAGE = 13


def _suppression(finding_id: str = "tx-origin", commit: str = COMMIT) -> dict:
    return {"tool": "slither", "finding_id": finding_id, "file": "src/Vault.sol",
            "line_range": "20-25", "commit": commit,
            "justification": "bounded by design", "reviewer": "brad"}


def _exception(commit: str = COMMIT) -> dict:
    return {"kind": "coverage", "tool": "forge-coverage", "finding_id": "uncovered-branch",
            "file": "src/Vault.sol", "function": "fallback", "commit": commit,
            "justification": "unreachable guard", "reviewer": "brad"}


class Stage13Evaluator(support.FixtureCase):
    def _signed_eng(self, label: str, *, suppressions: list | None = None,
                    exceptions: list | None = None, acks: dict | None = None,
                    include_ratification: bool = True, trail: tuple | None = None,
                    agent_triage: bool = True, **overrides) -> tuple[Engagement, FakeCast]:
        """`trail` is another trail than the fixture's: (ledger lines, the client allowed
        egress, the config says egress)."""
        eng = Engagement(self.root / label)
        docs = {
            "review/THREAT_MODEL.md": THREAT_MODEL_13,
            "review/SPEC_AUDIT.md": SPEC_AUDIT_13,
            "review/MANUAL_REVIEW_SIGNOFF.md": SIGNOFF_DOC_13,
            "artifacts/ACCESS_CONTROL_MATRIX.json": ACCESS_MATRIX_13,
        }
        docs.update(overrides)
        for rel, content in docs.items():
            if content is not None:
                eng.write(rel, content)
        if suppressions is not None:
            eng.write(governance.SUPPRESSIONS, suppressions)
        if exceptions is not None:
            eng.write(governance.EXCEPTIONS, exceptions)
        if trail is None:
            eng.write_all(support.trail_files())  # the trail the gate reads, then settled
            leave = tuple(support.TRAIL_LISTED)
        else:
            from hacvsp import acks as acks_module
            records, allowed, config = trail
            eng.write("engagement.json", support.config(client={"allows_third_party_egress": allowed},
                                                         applicability={"agent_triage": agent_triage}))
            eng.write(acks_module.DEFAULT_LEDGER, "\n".join(records) + "\n")
            eng.write(acks_module.CONFIG, {"egress": {"semantic": config}})
            eng.write_all(support.trail_listed(records))
            leave = tuple(support.trail_listed(records))
        support.settle_trail(eng, leave=leave)
        if acks is not None:
            eng.write(signing.ACKS, acks)
        elif trail is not None:
            from hacvsp import acks as acks_module
            acks_module.write(eng.dir, support.TRAIL_NOW)

        s_list = suppressions or []
        e_list = exceptions or []
        base = {"engagement": "demo", "repo": "https://example.invalid/demo",
                "commit": sig.commit32(COMMIT),
                "suppressionRoot": governance.root_of(s_list),
                "exceptionsRoot": governance.root_of(e_list, "exception")}
        if (s_list or e_list) and include_ratification:
            eng.write("signatures/ratifications.eip712.json",
                      sig.typed_data(sig.RATIFICATION, {**base, "issuedAt": 1700000000}))
            eng.write("signatures/ratifications.sig", SIGNATURE + "\n")

        fields = {
            **base,
            "threatModel": sig.digest_file(eng.path("review/THREAT_MODEL.md")) or sig.digest(b""),
            "specAudit": sig.digest_file(eng.path("review/SPEC_AUDIT.md")) or sig.digest(b""),
            "signoffDoc": sig.digest_file(eng.path("review/MANUAL_REVIEW_SIGNOFF.md")) or sig.digest(b""),
            "accessMatrix": sig.digest_file(eng.path(signing.ACCESS_MATRIX)) or sig.digest(b""),
            "aiwranglerAcks": sig.digest_file(eng.path(signing.ACKS)) or sig.digest(b""),
            "toolchain": sig.digest(sig.canonical(TOOLCHAIN)),
            "issuedAt": 1700000000,
        }
        eng.write("signatures/signoff.eip712.json", sig.typed_data(sig.SIGNOFF, fields))
        eng.write("signatures/signoff.sig", SIGNATURE + "\n")
        cast = FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
        return eng, cast

    def _eval(self, eng: Engagement, cast: FakeCast):
        run_id = eng.run(STAGE, {})
        with support.tmpdir() as reg_dir:
            reg = registry_file(reg_dir)
            with mock.patch.object(sig, "REVIEWERS", reg), mock.patch.object(sig.subprocess, "run", cast):
                return evaluate(eng, STAGE, run_id)

    def test_valid_docs_matrix_and_signoff_is_go_on_a_passing_trail(self):
        """PR 4, D66: the trail is required, and one that passes leaves nothing to warn of."""
        eng, cast = self._signed_eng("clean-go")
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertEqual(v.details["signer:signoff"]["address"], ANVIL)
        self.assertTrue(v.details["aiwrangler_acks"]["present"])
        self.assertEqual(v.warnings, [])
        self.assertIn("checked by AiWrangler's deterministic gates only",
                      v.details["aiwrangler_acks"]["statement"])

    def test_the_synthetic_vacuity_record_is_refused_and_a_written_one_changes_nothing(self):
        """tests/e2e_vacuity.py writes a record that takes a synthetic engagement through
        Stage 12. No signature binds that record, so the sign-off is where it stops."""
        hand = "# Kontrol vacuity\n\n## test_Proof_setThenRead\n\n`value` is the proof's argument.\n"
        eng, cast = self._signed_eng("hand-written-record", **{"review/KONTROL_VACUITY.md": hand})
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertNotIn("vacuity.synthetic", {check.id for check in v.checks})
        synthetic = e2e_vacuity.record("demo", "20261216T000000Z-s12-abcdef", ["test_Proof_setThenRead"],
                                       "2026-12-16T00:00:00Z")
        eng, cast = self._signed_eng("synthetic-record", **{"review/KONTROL_VACUITY.md": synthetic})
        v = self._eval(eng, cast)
        self.assertEqual((v.decision(), failed_ids(v)), ("NO_GO", {"vacuity.synthetic"}))
        self.assertIn("tests/e2e_vacuity.py", next(c for c in v.checks if c.id == "vacuity.synthetic").detail)
        # The signature holds as before. The refusal is the record's alone.
        self.assertEqual(v.details["signer:signoff"]["address"], ANVIL)

    def test_the_record_the_tool_writes_after_a_stage_12_run_is_refused_here(self):
        """End to end on fixtures: a synthetic engagement passes Stage 12 with the record,
        and the sign-off will not have it."""
        eng, cast = self._signed_eng("through-stage-12")
        run_id = eng.run(12, stage12_files(), [dict(t) for t in stage12_tools()])
        passed = evaluate(eng, 12, run_id).to_dict()
        self.assertEqual(passed["details"]["kontrol"]["passed"], ["test_Proof_setThenRead"])
        ledger.append(eng.dir, ledger.build_record(eng.dir, 12, passed))
        self.assertEqual(e2e_vacuity.write(eng.dir, written="2026-12-16T00:00:00Z"),
                         ["test_Proof_setThenRead"])
        # The record was written after the trail was checked: the sign-off refuses an
        # uncommitted file the check did not list (PR 4's rule). Commit it, as the work
        # would be, so that the refusal below is the record's alone.
        support.settle_trail(eng)
        self.assertEqual(evaluate(eng, 12, run_id).decision(), "GO")
        v = self._eval(eng, cast)
        self.assertEqual((v.decision(), failed_ids(v)), ("NO_GO", {"vacuity.synthetic"}))

    def test_an_absent_export_is_no_go_naming_the_command(self):
        """Until PR 4 the gate hashed review/aiwrangler-acks.json when present and warned
        when it was not. An empty result is not a pass: it is NO_GO now."""
        eng, cast = self._signed_eng("absent-acks")
        eng.path(signing.ACKS).unlink()
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("aiwrangler.acks", failed_ids(v))
        self.assertIn("`hacvsp acks --engagement <slug>`",
                      next(c.detail for c in v.checks if c.id == "aiwrangler.acks"))
        self.assertFalse(v.details["aiwrangler_acks"]["present"])

    def test_the_export_is_bound_into_the_signoff_and_judged(self):
        eng, cast = self._signed_eng("with-acks")
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertEqual(v.details["aiwrangler_acks"]["digest"], sig.digest_file(eng.path(signing.ACKS)))
        # Changed after signing, the export is neither what was signed nor what the ledger derives.
        eng.write(signing.ACKS, {"checks": [{"action": "pass"}], "acks": []})
        v2 = self._eval(eng, cast)
        self.assertEqual(v2.decision(), "NO_GO")
        self.assertIn("aiwrangler.acks.derivation", failed_ids(v2))
        self.assertIn("sig:signoff.payload", failed_ids(v2))

    def test_an_export_that_is_not_json_is_no_go(self):
        eng, cast = self._signed_eng("bad-acks")
        eng.write(signing.ACKS, "{not json")
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("aiwrangler.acks.shape", failed_ids(v))

    def test_missing_review_document_is_no_go(self):
        for rel in ("review/THREAT_MODEL.md", "review/SPEC_AUDIT.md", "review/MANUAL_REVIEW_SIGNOFF.md"):
            with self.subTest(missing=rel):
                eng, cast = self._signed_eng(f"miss-{Path(rel).stem}", **{rel: None})
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn(f"file:{rel}", failed_ids(v))

    def test_missing_mandatory_section_heading_is_no_go(self):
        cases = [
            ("review/THREAT_MODEL.md", "THREAT_MODEL.md",
             THREAT_MODEL_13.replace("## MEV Exposure", "## Other"), "MEV Exposure"),
            ("review/SPEC_AUDIT.md", "SPEC_AUDIT.md",
             SPEC_AUDIT_13.replace("## Whitepaper Concordance", "## Notes"), "Whitepaper Concordance"),
            ("review/MANUAL_REVIEW_SIGNOFF.md", "MANUAL_REVIEW_SIGNOFF.md",
             SIGNOFF_DOC_13.replace("## Suppression Audit", "## Misc"), "Suppression Audit"),
        ]
        for rel, doc, text, missing_heading in cases:
            with self.subTest(doc=doc, missing=missing_heading):
                eng, cast = self._signed_eng(f"sec-{Path(doc).stem}", **{rel: text})
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn(f"review:{doc}.sections", failed_ids(v))
                self.assertTrue(any(missing_heading in f for f in v.failures), v.failures)

    def test_missing_or_malformed_access_matrix_is_no_go(self):
        for label, content, want in (
            ("missing", None, f"file:{signing.ACCESS_MATRIX}"),
            ("not json", "{bad", f"file:{signing.ACCESS_MATRIX}"),
            ("not object", "[]", "access_matrix.shape"),
            ("missing rows", {"summary": {}}, "access_matrix.rows"),
        ):
            with self.subTest(case=label):
                eng, cast = self._signed_eng(f"mat-{label.replace(' ', '-')}",
                                             **{signing.ACCESS_MATRIX: content})
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn(want, failed_ids(v))

    def test_tampering_doc_or_matrix_after_signing_is_no_go_naming_field(self):
        for rel, field_name in (
            ("review/THREAT_MODEL.md", "threatModel"),
            ("review/SPEC_AUDIT.md", "specAudit"),
            ("review/MANUAL_REVIEW_SIGNOFF.md", "signoffDoc"),
            (signing.ACCESS_MATRIX, "accessMatrix"),
        ):
            with self.subTest(tampered=rel):
                eng, cast = self._signed_eng(f"tamper-{field_name}")
                if rel.endswith(".json"):
                    eng.write(rel, {"rows": [{"function": "x"}]})
                else:
                    eng.write(rel, eng.path(rel).read_text() + "\nextra line\n")
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn("sig:signoff.payload", failed_ids(v))
                detail = next(c.detail for c in v.checks if c.id == "sig:signoff.payload")
                self.assertIn(field_name, detail)

    def test_legacy_ssh_signoff_and_summary_are_not_accepted(self):
        eng = Engagement(self.root / "legacy-ssh")
        for rel, content in stage13_eng().items():
            if not rel.startswith("signatures/"):
                eng.write(rel, content)
        support.settle_trail(eng)
        eng.write("artifacts/expert-review-summary.json", {
            "deliverables": {"THREAT_MODEL.md": True, "SPEC_AUDIT.md": True,
                             "MANUAL_REVIEW_SIGNOFF.md": True},
            "signature_verified": True,
        })
        eng.write("signatures/manual-signoff.sig", "-----BEGIN SSH SIGNATURE-----\nfake\n")
        eng.write("signatures/manual-signoff.pub", "ssh-ed25519 AAAA fake\n")
        cast = FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("file:signatures/signoff.eip712.json", failed_ids(v))
        self.assertIn("file:signatures/signoff.sig", failed_ids(v))

    def test_unregistered_signer_is_no_go(self):
        eng, _ = self._signed_eng("unreg")
        cast = FakeCast(code=1, err=f"Validation failed. Address {ANVIL} did not sign this message.\n")
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("sig:signoff.valid", failed_ids(v))

    def test_suppressions_and_exceptions_require_ratification_in_stage_13(self):
        # Suppression without ratification fails even with a valid signoff.
        eng, cast = self._signed_eng("unrat-supp", suppressions=[_suppression()],
                                     include_ratification=False)
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("suppressions.ratified", failed_ids(v))

        # Exception without ratification fails even with a valid signoff.
        eng2, cast2 = self._signed_eng("unrat-exc", exceptions=[_exception()],
                                       include_ratification=False)
        v2 = self._eval(eng2, cast2)
        self.assertEqual(v2.decision(), "NO_GO")
        self.assertIn("exceptions.ratified", failed_ids(v2))

        # With valid ratification + valid signoff, both pass.
        eng3, cast3 = self._signed_eng("rat-both", suppressions=[_suppression()],
                                       exceptions=[_exception()], include_ratification=True)
        v3 = self._eval(eng3, cast3)
        self.assertEqual(v3.decision(), "GO", v3.failures)
        self.assertEqual(v3.details["signer:ratifications"]["address"], ANVIL)
        self.assertEqual(v3.details["signer:signoff"]["address"], ANVIL)


@unittest.skipUnless(REAL_CAST, "cast is not on the PATH: the real cast is in the tools image, or Foundry 1.9.0 on the host")
class Stage13WithRealCast(support.FixtureCase):
    """End-to-end Stage 13 sign-off and ratification with real cast 1.9.0 and Anvil key 0."""

    def test_real_signoff_and_ratification_pass_until_doc_or_governance_changes(self):
        eng = Engagement(self.root / "real-cast-s13")
        bin_dir = self.root / "bin"
        bin_dir.mkdir(exist_ok=True)
        fwd = bin_dir / "cast"
        fwd.write_text(FORWARD)
        fwd.chmod(fwd.stat().st_mode | stat.S_IXUSR)
        reg = registry_file(self.root)

        eng.write_all({
            "review/THREAT_MODEL.md": THREAT_MODEL_13,
            "review/SPEC_AUDIT.md": SPEC_AUDIT_13,
            "review/MANUAL_REVIEW_SIGNOFF.md": SIGNOFF_DOC_13,
            signing.ACCESS_MATRIX: ACCESS_MATRIX_13,
            governance.SUPPRESSIONS: [_suppression()],
        })
        eng.write_all(support.trail_files())
        support.settle_trail(eng)

        with mock.patch.object(sig, "REVIEWERS", reg), \
                mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                mock.patch.dict(os.environ, {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}):
            signing.sign(eng.dir, "ratifications", "ledger", cast="cast")
            signing.sign(eng.dir, "signoff", "ledger", cast="cast")

        with mock.patch.object(sig, "REVIEWERS", reg):
            run_id = eng.run(STAGE, {})
            v = evaluate(eng, STAGE, run_id)
            self.assertEqual(v.decision(), "GO", v.failures)
            self.assertEqual(v.details["signer:signoff"]["address"], ANVIL)
            self.assertEqual(v.details["signer:ratifications"]["address"], ANVIL)

            # Mutating THREAT_MODEL.md invalidates the sign-off.
            eng.write("review/THREAT_MODEL.md", THREAT_MODEL_13 + "\npost-sign edit\n")
            v2 = evaluate(eng, STAGE, eng.run(STAGE, {}))
            self.assertEqual(v2.decision(), "NO_GO")
            self.assertIn("sig:signoff.payload", failed_ids(v2))
            self.assertIn("threatModel", next(c.detail for c in v2.checks if c.id == "sig:signoff.payload"))

            # Restoring THREAT_MODEL.md and adding a suppression breaks both signatures.
            eng.write("review/THREAT_MODEL.md", THREAT_MODEL_13)
            eng.write(governance.SUPPRESSIONS, [_suppression(), _suppression("reentrancy-eth")])
            v3 = evaluate(eng, STAGE, eng.run(STAGE, {}))
            self.assertEqual(v3.decision(), "NO_GO")
            self.assertIn("sig:ratifications.payload", failed_ids(v3))
            self.assertIn("sig:signoff.payload", failed_ids(v3))


if __name__ == "__main__":
    unittest.main()
