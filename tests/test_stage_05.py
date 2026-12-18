"""Stage 5. With a baseline declared, the old runner logged every contract as new
(a doubled path), the old gate required no diff, and an initializer check that
examined nothing passed (reproduction R3)."""
import copy
import os
import shutil
import subprocess
import unittest

import support
from support import COMMIT, Engagement, evaluate, failed_ids
from test_gates import FIXTURES

STAGE = 5
CUR = "storage-layouts-current/Vault.json"
BASE = "storage-layouts-baseline/Vault.json"
DIFF = "storage-layout-diff-Vault.json"
MANIFEST = "storage-baseline-manifest.json"
INIT = "initializer-check.json"
SELECT = "diamond-selector-check.json"
BASELINE = "b" * 40
GAP = "t_array(t_uint256)49_storage"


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


VAULT = "pragma solidity ^0.8.0;\ncontract Vault { uint256 public x; }\n"
# The tool reads a namespace from a source text as `<name>.erc7201<suffix>`.
NS_V1 = VAULT + '// storage location: "vault.v1.erc7201.sol"\n'
NS_V2 = VAULT + '// storage location: "vault.v2.erc7201.sol"\n'
MOVED_NS = [{"issue": "new ERC-7201 namespace introduced: vault.v2.erc7201.sol"},
            {"issue": "ERC-7201 namespace removed: vault.v1.erc7201.sol"}]


def repository(eng, commits: list[dict]) -> list[str]:
    """The client's checkout as a git repository: one commit a dictionary, each the
    whole of src/ at that commit. The engagement's target points at it, as
    engagement.create makes it. The commit hashes, in order."""
    repo = eng.dir / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, **support.GIT_IDENTITY}

    def git(*args):
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                              env=env, text=True).stdout.strip()

    git("init", "-q", "-b", "main")
    hashes = []
    for files in commits:
        shutil.rmtree(repo / "src", ignore_errors=True)
        if files:
            (repo / "src").mkdir()
            for rel, text in files.items():
                (repo / "src" / rel).write_text(text)
        git("add", "-A")
        git("commit", "-q", "--allow-empty", "-m", "sources")
        hashes.append(git("rev-parse", "HEAD"))
    target = eng.dir / "target"
    if not target.is_symlink():
        target.rmdir()
    target.symlink_to("repo", target_is_directory=True)
    return hashes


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

    def sources(self, before: dict, now: dict) -> tuple:
        """An engagement whose checkout is a git repository with two commits, `before`
        then `now`: the whole of src/ at each. The engagement, and the two hashes."""
        self._n += 1
        eng = Engagement(self.root / f"sources-{self._n}")
        old, new = repository(eng, [before, now])
        eng.commit = new
        return eng, old, new

    def diffed(self, eng, old, report, cur=APPENDED):
        """A verdict on a run of `eng` at its pinned commit, with `old` declared as the
        baseline and Vault recorded diffed."""
        eng.write("engagement.json", support.config(
            baseline_commit=old, target={"repo": "https://example.invalid/demo", "commit": eng.commit, "subdir": None}))
        files = self.files((CUR, cur), (BASE, OLD),
                           (MANIFEST, {"baseline_commit": old, "contracts": {"Vault": {"status": "diffed"}}}),
                           (DIFF, report))
        return evaluate(eng, STAGE, eng.run(STAGE, files))

    def test_an_append_after_the_gap_with_a_clean_report_is_go(self):
        eng, old, _ = self.sources({"Vault.sol": VAULT}, {"Vault.sol": VAULT})
        verdict = self.diffed(eng, old, clean())
        self.assertEqual(verdict.decision(), "GO", verdict.failures)

    def test_a_checkout_that_is_no_repository_judges_no_diff(self):
        """The namespace verdict is read from the sources of two commits. Without a
        repository to read them from, the diff is refused, not passed."""
        files = self.baseline("diffed", cur=APPENDED, diff=clean())
        verdict = self.verdict(files, baseline_commit=BASELINE)
        self.assertIn("baseline.diff:Vault", failed_ids(verdict))

    def test_the_namespace_verdict_is_derived_again_from_the_two_commits(self):
        """Until 2026-12-18 the gate took the sealed report's namespace_issues as it
        stood: a layout holds no namespace, so there was nothing to check it against."""
        eng, old, _ = self.sources({"Vault.sol": NS_V1}, {"Vault.sol": NS_V2})
        verdict = self.diffed(eng, old, clean())  # the report says nothing changed
        self.assertEqual(verdict.decision(), "NO_GO")
        detail = next(c.detail for c in verdict.checks if c.id == "baseline.diff:Vault")
        self.assertIn("does not match the sources of the two commits", detail)
        self.assertIn("it names the namespace issues [] and they hold ", detail)
        self.assertIn("new ERC-7201 namespace introduced: vault.v2.erc7201.sol", detail)
        honest = self.diffed(eng, old, {**clean(), "namespace_issues": MOVED_NS})
        self.assertEqual(honest.decision(), "NO_GO")  # and an honest report is still a finding
        self.assertIn("new ERC-7201 namespace introduced", next(
            c.detail for c in honest.checks if c.id == "baseline.diff:Vault"))

    def test_a_report_naming_an_issue_the_sources_do_not_hold_is_no_go(self):
        invented = {"issue": "ERC-7201 namespace removed: vault.v1.erc7201.sol"}
        eng, old, _ = self.sources({"Vault.sol": NS_V1}, {"Vault.sol": NS_V1})
        verdict = self.diffed(eng, old, {**clean(), "namespace_issues": [invented]})
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("does not match the sources of the two commits",
                      next(c.detail for c in verdict.checks if c.id == "baseline.diff:Vault"))

    def test_a_baseline_with_no_namespace_asks_for_nothing(self):
        """The tool's rule: with no namespace at the baseline there is nothing to keep."""
        eng, old, _ = self.sources({"Vault.sol": VAULT}, {"Vault.sol": NS_V1})
        self.assertEqual(self.diffed(eng, old, clean()).decision(), "GO")

    def test_a_baseline_commit_the_checkout_does_not_hold_is_no_go(self):
        eng, _, _ = self.sources({"Vault.sol": VAULT}, {"Vault.sol": VAULT})
        verdict = self.diffed(eng, "e" * 40, clean())
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("cannot be read from the checkout",
                      next(c.detail for c in verdict.checks if c.id == "baseline.diff:Vault"))

    def test_a_commit_with_no_src_tree_is_refused_rather_than_judged_empty(self):
        """Nothing was read for the namespace check: an empty result is not a pass. The
        tool itself reads a missing src/ as no namespace."""
        eng, old, _ = self.sources({}, {"Vault.sol": NS_V1})
        verdict = self.diffed(eng, old, clean())
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("baseline commit " + old[:12] + " holds no src/ tree: no source was read",
                      next(c.detail for c in verdict.checks if c.id == "baseline.diff:Vault"))
        eng, old, new = self.sources({"Vault.sol": NS_V1}, {})
        eng.commit = new
        self.assertIn("current commit " + new[:12] + " holds no src/ tree", next(
            c.detail for c in self.diffed(eng, old, clean()).checks if c.id == "baseline.diff:Vault"))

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
