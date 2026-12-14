"""Stage 1. Each case passed the old gate, which read a summary the runner wrote
and never opened a tool report. The reproduction is LEGACY in test_gates.py."""
import copy
import unittest

import support
from support import evaluate
from test_gates import FIXTURES, SHA

STAGE = 1
LOCKED_NPM = {"npm": True, "npm_dependencies": 3, "cargo": False, "submodules": 0,
              "lockfiles": ["package-lock.json"], "dependency_roots": True}
CARGO = {"npm": False, "npm_dependencies": 0, "cargo": True, "submodules": 0,
         "lockfiles": ["Cargo.lock"], "dependency_roots": True}


def trivy(*vulns):
    return {"SchemaVersion": 2, "ArtifactName": "dir:.", "Results": [
        {"Target": "package-lock.json", "Vulnerabilities": list(vulns)}]}


def cve(vid, severity):
    return {"VulnerabilityID": vid, "PkgName": "left-pad", "Severity": severity}


def npm_audit(severity=None):
    vulns = {} if severity is None else {"left-pad": {"severity": severity, "via": []}}
    return {"vulnerabilities": vulns}


def cargo_audit(*advisories):
    return {"vulnerabilities": {"found": bool(advisories), "count": len(advisories), "list": [
        {"advisory": {"id": a, "package": "serde"}, "package": {"name": "serde", "version": "1.0"}}
        for a in advisories]}}


class Stage1(support.FixtureCase):
    def files(self, **replace):
        """The good fixture with some artifacts replaced, by exact name."""
        files = copy.deepcopy(FIXTURES[STAGE]["run"])
        files.update(replace)
        return files

    def test_a_critical_cve_in_the_trivy_report_is_no_go(self):
        files = self.files(**{"trivy-results.json": trivy(cve("CVE-2026-0001", "CRITICAL"))})
        self.assertEqual(self.decision(STAGE, files), "NO_GO")

    def test_high_and_medium_cves_are_no_go_and_low_is_reported(self):
        for severity, expected in (("HIGH", "NO_GO"), ("MEDIUM", "NO_GO"), ("LOW", "GO")):
            with self.subTest(severity=severity):
                files = self.files(**{"trivy-results.json": trivy(cve("CVE-2", severity))})
                self.assertEqual(self.decision(STAGE, files), expected)

    def test_a_forged_summary_is_not_read(self):
        """dependency-summary.json was the old gate's only input. This gate does not
        read it, so a spotless one beside a critical CVE changes nothing."""
        files = self.files(**{"trivy-results.json": trivy(cve("CVE-2026-0001", "CRITICAL"))})
        files["dependency-summary.json"] = {
            "submodule_issues": 0, "floating_dependencies": 0,
            "trivy": {"critical": 0, "high": 0, "medium": 0, "total": 0}, "suppressed": []}
        self.assertEqual(self.decision(STAGE, files), "NO_GO")

    def test_a_submodule_not_at_its_recorded_commit_is_no_go(self):
        one = dict(FIXTURES[STAGE]["run"]["manifests.json"], submodules=1)
        for status in ("-abc123 lib/forge-std (v1.9.0)", "+abc123 lib/forge-std (v1.9.0)",
                       "Uabc123 lib/forge-std", ""):
            with self.subTest(status=status):
                files = self.files(**{"manifests.json": one, "submodule-status.txt": status + "\n"})
                self.assertEqual(self.decision(STAGE, files), "NO_GO")
        files = self.files(**{"manifests.json": one,
                              "submodule-status.txt": " abc123 lib/forge-std (v1.9.0)\n"})
        self.assertEqual(self.decision(STAGE, files), "GO")

    def test_any_common_npm_lockfile_is_accepted(self):
        """The old runner failed every npm project that had no package-lock.json."""
        for lock in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
                     "bun.lock", "bun.lockb"):
            with self.subTest(lock=lock):
                manifests = dict(LOCKED_NPM, lockfiles=[lock])
                files = self.files(**{"manifests.json": manifests, "npm-audit.json": npm_audit()})
                self.assertEqual(self.decision(STAGE, files), "GO")

    def test_npm_dependencies_without_a_lockfile_is_no_go(self):
        files = self.files(**{"manifests.json": dict(LOCKED_NPM, lockfiles=[]),
                              "npm-audit.json": npm_audit()})
        self.assertEqual(self.decision(STAGE, files), "NO_GO")

    def test_a_package_json_with_nothing_to_lock_needs_no_lockfile(self):
        manifests = dict(LOCKED_NPM, npm_dependencies=0, lockfiles=[], dependency_roots=False)
        files = self.files(**{"manifests.json": manifests, "npm-audit.json": npm_audit()})
        self.assertEqual(self.decision(STAGE, files), "GO")

    def test_an_unreviewed_npm_advisory_is_no_go(self):
        """The old runner recorded npm audit, and nothing ever gated on it."""
        for severity, expected in (("critical", "NO_GO"), ("high", "NO_GO"),
                                   ("moderate", "NO_GO"), ("low", "GO")):
            with self.subTest(severity=severity):
                files = self.files(**{"manifests.json": LOCKED_NPM,
                                      "npm-audit.json": npm_audit(severity)})
                self.assertEqual(self.decision(STAGE, files), expected)

    def test_a_cargo_project_without_an_audit_is_no_go(self):
        self.assertEqual(self.decision(STAGE, self.files(**{"manifests.json": CARGO})), "NO_GO")

    def test_a_cargo_vulnerability_is_no_go(self):
        files = self.files(**{"manifests.json": CARGO, "cargo-audit.json": cargo_audit()})
        self.assertEqual(self.decision(STAGE, files), "GO")
        files = self.files(**{"manifests.json": CARGO,
                              "cargo-audit.json": cargo_audit("RUSTSEC-2026-0001")})
        self.assertEqual(self.decision(STAGE, files), "NO_GO")

    def test_dependencies_with_nothing_checksummed_is_no_go(self):
        self.assertEqual(self.decision(STAGE, self.files(
            **{"dependency-checksums.sha256": ""})), "NO_GO")

    def test_a_malformed_checksum_line_is_no_go(self):
        self.assertEqual(self.decision(STAGE, self.files(
            **{"dependency-checksums.sha256": "zz  foundry.toml\n"})), "NO_GO")

    def test_a_suppression_is_not_honored_until_its_ratification_can_be_verified(self):
        files = self.files(**{"trivy-results.json": trivy(cve("CVE-2026-0001", "CRITICAL"))})
        eng, run_id = self.build(STAGE, files, **{
            "governance/suppressions.json": [{
                "tool": "trivy", "finding_id": "CVE-2026-0001", "file": "package-lock.json",
                "commit": "c" * 40, "justification": "not reachable from the build",
                "reviewer": "brad", "package": "left-pad"}]})
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertTrue(any(f.startswith("suppressions.ratified") for f in verdict.failures),
                        verdict.failures)

    def test_a_loose_suppression_is_invalid(self):
        solid = {"tool": "trivy", "finding_id": "CVE-1", "file": "package-lock.json",
                 "commit": "c" * 40, "justification": "j", "reviewer": "r", "line_range": "1-2"}
        for change in ({"tool": "any"}, {"file": ""}, {"justification": ""}, {"commit": "d" * 40},
                       {"line_range": "", "function": "", "package": ""}):
            with self.subTest(change=change):
                eng, run_id = self.build(STAGE, FIXTURES[STAGE]["run"], **{
                    "governance/suppressions.json": [dict(solid, **change)]})
                failed = {c.id for c in evaluate(eng, STAGE, run_id).checks if not c.ok}
                self.assertIn("suppressions.valid", failed)

    def test_both_suppression_files_is_no_go(self):
        from hacvsp import governance
        eng, run_id = self.build(STAGE, FIXTURES[STAGE]["run"], **{
            governance.SUPPRESSIONS: [], governance.LEGACY_SUPPRESSIONS: []})
        failed = {c.id for c in evaluate(eng, STAGE, run_id).checks if not c.ok}
        self.assertIn("suppressions.single_source", failed)

    def test_a_checksum_line_survives_a_good_fixture(self):
        self.assertIn(SHA, FIXTURES[STAGE]["run"]["dependency-checksums.sha256"])


if __name__ == "__main__":
    unittest.main()
