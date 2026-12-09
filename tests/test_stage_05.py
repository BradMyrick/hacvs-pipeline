"""Stage 5. With a baseline declared, the old runner logged every contract as new
(a doubled path), the old gate required no diff, and an initializer check that
examined nothing passed (reproduction R3)."""
import copy
import unittest

import support
from support import COMMIT, evaluate
from test_gates import FIXTURES

STAGE = 5
CUR = "storage-layouts-current/Vault.json"
BASE = "storage-layouts-baseline/Vault.json"
DIFF = "storage-layout-diff-Vault.json"
MANIFEST = "storage-baseline-manifest.json"
INIT = "initializer-check.json"
SELECT = "diamond-selector-check.json"
BASELINE = "b" * 40
GAP = "t_array($t_uint256)49_storage"


def row(label, type_, slot):
    return {"contract": "Vault", "label": label, "type": type_, "offset": 0, "slot": str(slot)}


def layout(*rows):
    return {"storage": list(rows)}


OLD = layout(row("owner", "t_address", 0), row("__gap", GAP, 1))
APPENDED = layout(row("owner", "t_address", 0), row("__gap", GAP, 1), row("newVar", "t_uint256", 50))
MOVED = layout(row("__gap", GAP, 0), row("owner", "t_address", 1))
GAP_TOO_BIG = layout(row("owner", "t_address", 0), row("newVar", "t_uint256", 1),
                     row("__gap", GAP, 2))


def clean(name="Vault"):
    return {"contract": name, "collisions": [], "gap_issues": [], "namespace_issues": []}


class Stage5(support.FixtureCase):
    def files(self, *replace_pairs, **extra):
        files = copy.deepcopy(FIXTURES[STAGE]["run"])
        files.update(dict(replace_pairs))
        files.update(extra)
        return files

    def verdict(self, files, **config):
        eng, run_id = self.build(STAGE, files, **{"engagement.json": support.config(**config)})
        return evaluate(eng, STAGE, run_id)

    def failed(self, files, **config) -> set:
        verdict = self.verdict(files, **config)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.failures)
        return {c.id for c in verdict.checks if not c.ok}

    def baseline(self, status, cur=OLD, base=OLD, diff=None, declared=BASELINE):
        files = self.files((CUR, cur), (BASE, base),
                           (MANIFEST, {"baseline_commit": declared, "contracts": {"Vault": {"status": status}}}))
        if diff is not None:
            files[DIFF] = diff
        return files

    def test_a_contract_that_can_be_initialized_must_have_been_examined(self):
        for checked, issues, expected in ((0, [], "NO_GO"), (1, [], "GO"), (1, ["V: no lock"], "NO_GO")):
            with self.subTest(checked=checked, issues=issues):
                init = {"checked": checked, "issues": issues, "initializable_contracts": ["Vault"]}
                self.assertEqual(self.verdict(self.files((INIT, init))).decision(), expected)

    def test_nothing_initializable_needs_no_examination(self):
        init = {"checked": 0, "issues": [], "initializable_contracts": []}
        self.assertEqual(self.verdict(self.files((INIT, init))).decision(), "GO")

    def test_without_a_declared_baseline_diff_evidence_is_a_failure(self):
        files = self.files((DIFF, clean()))
        self.assertIn("baseline.undeclared", self.failed(files))

    def test_a_declared_baseline_must_be_the_one_the_manifest_diffed_against(self):
        files = self.baseline("diffed", diff=clean(), declared="e" * 40)
        self.assertIn("baseline.same", self.failed(files, baseline_commit=BASELINE))

    def test_every_current_contract_needs_a_baseline_status(self):
        files = self.files((CUR, OLD), (MANIFEST, {"baseline_commit": BASELINE, "contracts": {}}))
        self.assertIn("baseline.covered", self.failed(files, baseline_commit=BASELINE))
        files = self.files((CUR, OLD),
                           (MANIFEST, {"baseline_commit": BASELINE,
                                       "contracts": {"Vault": {"status": "no_baseline_layout"}}}))
        self.assertIn("baseline.status:Vault", self.failed(files, baseline_commit=BASELINE))

    def test_diffed_requires_a_sealed_report(self):
        self.assertIn("baseline.diff:Vault", self.failed(self.baseline("diffed"), baseline_commit=BASELINE))

    def test_new_is_a_lie_when_the_baseline_has_a_layout(self):
        self.assertIn("baseline.new:Vault", self.failed(self.baseline("new"), baseline_commit=BASELINE))
        files = self.files((CUR, OLD), (MANIFEST, {"baseline_commit": BASELINE,
                                                   "contracts": {"Vault": {"status": "new"}}}))
        self.assertEqual(self.verdict(files, baseline_commit=BASELINE).decision(), "GO")

    def test_the_diff_is_taken_again_here_not_read_from_the_report(self):
        """A clean sealed report over layouts that actually differ."""
        self.assertIn("baseline.diff:Vault", self.failed(
            self.baseline("diffed", cur=MOVED, diff=clean()), baseline_commit=BASELINE))
        self.assertIn("baseline.diff:Vault", self.failed(
            self.baseline("diffed", cur=GAP_TOO_BIG, diff=clean()), baseline_commit=BASELINE))

    def test_a_sealed_report_that_disagrees_with_the_layouts_is_no_go(self):
        noisy = {"contract": "Vault", "collisions": [{"var": "owner", "issue": "slot moved"}],
                 "gap_issues": [], "namespace_issues": []}
        self.assertIn("baseline.diff:Vault", self.failed(
            self.baseline("diffed", cur=APPENDED, diff=noisy), baseline_commit=BASELINE))

    def test_an_append_after_the_gap_with_a_clean_report_is_go(self):
        files = self.baseline("diffed", cur=APPENDED, diff=clean())
        verdict = self.verdict(files, baseline_commit=BASELINE)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)

    def test_a_report_without_its_result_lists_is_no_go(self):
        stripped = {"contract": "Vault", "collisions": [], "gap_issues": []}
        self.assertIn("baseline.diff:Vault", self.failed(
            self.baseline("diffed", diff=stripped), baseline_commit=BASELINE))

    def test_a_declared_diamond_needs_real_selectors_without_collisions(self):
        diamond = {"applicability": {"proxy_architectures": ["Diamond / ERC-2535"]}}
        hit = [{"selector": "0x2f2ff15d", "signatures": ["transfer(address,uint256)"],
                "contracts": ["FacetA", "FacetB"]}]
        self.assertIn("diamond.selectors", self.failed(self.files((SELECT, {
            "contracts_scanned": 2, "selectors": {}, "collisions": hit})), **diamond))
        self.assertIn("diamond.selectors", self.failed(self.files((SELECT, {
            "contracts_scanned": 0, "selectors": {}, "collisions": []})), **diamond))
        self.assertEqual(self.verdict(self.files((SELECT, {
            "contracts_scanned": 2, "selectors": {}, "collisions": []})), **diamond).decision(), "GO")

    def test_selector_collisions_outside_a_diamond_are_a_warning(self):
        hit = [{"selector": "0x2f2ff15d", "signatures": ["transfer(address,uint256)"],
                "contracts": ["A", "B"]}]
        verdict = self.verdict(self.files((SELECT, {
            "contracts_scanned": 2, "selectors": {}, "collisions": hit})))
        self.assertEqual(verdict.decision(), "GO")
        self.assertTrue(any("selectors.reported" in w for w in verdict.warnings))

    def test_baseline_commit_is_part_of_the_engagement_config(self):
        self.assertEqual(support.config(baseline_commit=BASELINE)["baseline_commit"], BASELINE)
        self.assertEqual(COMMIT, "c" * 40)


if __name__ == "__main__":
    unittest.main()
