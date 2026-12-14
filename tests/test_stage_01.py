"""Stage 1. Each case passed the old gate, which read a summary the runner wrote
and never opened a tool report. The reproduction is LEGACY in test_gates.py."""
import copy
import json
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import spec
from support import evaluate
from test_gates import FIXTURES, SHA

STAGE = 1
TRIVY = Path(__file__).resolve().parent / "fixtures" / "trivy-0.76.2"
LOCKED_NPM = {"npm": True, "npm_dependencies": 3, "cargo": False, "submodules": 0,
              "lockfiles": ["package-lock.json"], "dependency_roots": True}
CARGO = {"npm": False, "npm_dependencies": 0, "cargo": True, "submodules": 0,
         "lockfiles": ["Cargo.lock"], "dependency_roots": True}


def trivy(*vulns, version=None, **top):
    """A report in the shape trivy 0.76.2 writes with findings (tests/fixtures/trivy-0.76.2)."""
    return {"SchemaVersion": 2, "ArtifactName": "sbom.cyclonedx.json", "ArtifactType": "cyclonedx",
            "Trivy": {"Version": version or spec.load_pins()["TRIVY_VERSION"]},
            "Results": [{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
                         "Vulnerabilities": list(vulns)}], **top}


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

    ONE_SUBMODULE = {"submodules": [{"path": "lib/forge-std", "commit": "a" * 40, "copied": True}]}

    def judged(self, stage, files, run):
        """The decision on a run built with `run`, and what its gate said of each
        check that failed."""
        eng, run_id = self.build(stage, files, run=run)
        verdict = evaluate(eng, stage, run_id)
        return verdict.decision(), " | ".join(f"{c.id}: {c.detail}" for c in verdict.checks if not c.ok)

    def test_a_submodule_not_at_its_recorded_commit_is_no_go(self):
        one = dict(FIXTURES[STAGE]["run"]["manifests.json"], submodules=1)
        for status in ("-abc123 lib/forge-std (v1.9.0)", "+abc123 lib/forge-std (v1.9.0)",
                       "Uabc123 lib/forge-std", ""):
            with self.subTest(status=status):
                files = self.files(**{"manifests.json": one, "submodule-status.txt": status + "\n"})
                self.assertEqual(self.decision(STAGE, files, run={"work": self.ONE_SUBMODULE}), "NO_GO")
        files = self.files(**{"manifests.json": one,
                              "submodule-status.txt": " abc123 lib/forge-std (v1.9.0)\n"})
        self.assertEqual(self.decision(STAGE, files, run={"work": self.ONE_SUBMODULE}), "GO")

    def test_the_count_the_runner_wrote_is_held_against_the_run_s_copy_record(self):
        """The first engagement made with --subdir (2026-12-14) keeps .gitmodules at the
        root of its repository. The runner found no such file in the project directory
        and counted nothing, and the gate passed with "no git submodules are declared"
        while the run's copy record named lib/forge-std."""
        def case(count, status, record):
            manifests = dict(FIXTURES[STAGE]["run"]["manifests.json"], submodules=count)
            files = self.files(**{"manifests.json": manifests, "submodule-status.txt": status})
            return self.judged(STAGE, files, {"work": dict(self.ONE_SUBMODULE, submodules=record)})

        record = self.ONE_SUBMODULE["submodules"]
        decision, said = case(0, "", record)
        self.assertEqual(decision, "NO_GO")
        self.assertIn("submodules.counted: manifests.json counts 0 submodule(s); the run's copy record "
                      "lists 1 under the project directory: ['lib/forge-std']", said)
        # More than the record lists is refused too, whatever the status file says.
        two = " abc123 lib/forge-std (v1.9.0)\n abc123 lib/other (v1.0.0)\n"
        self.assertEqual(case(2, two, record)[0], "NO_GO")
        # A submodule of a submodule is in the record. The status the runner reads
        # lists the ones under the project directory, and there the two agree.
        nested = record + [{"path": "lib/forge-std/vendor/inner", "commit": "b" * 40, "copied": True}]
        self.assertEqual(case(1, " abc123 lib/forge-std (v1.9.0)\n", nested)[0], "GO")
        # A record that lists nothing and a runner that counts nothing agree.
        self.assertEqual(case(0, "", [])[0], "GO")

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

    # ---- the report as trivy 0.76.2 writes it (tests/fixtures/trivy-0.76.2) ----

    def captured(self, name):
        return json.loads((TRIVY / name).read_text())

    def failing(self, report):
        files = self.files(**{"trivy-results.json": report})
        eng, run_id = self.build(STAGE, files)
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.failures)
        self.assertIn("cve.unreviewed", {c.id for c in verdict.checks if not c.ok})
        return verdict

    def test_the_capture_is_of_the_trivy_that_is_pinned(self):
        self.assertEqual((TRIVY / "version.txt").read_text().strip(),
                         "Version: " + spec.load_pins()["TRIVY_VERSION"])

    def test_a_clean_repository_has_no_results_key_and_is_go(self):
        """trivy leaves `Results` out when it finds nothing. The first end-to-end run,
        2026-12-14, was NO_GO on a clean repository because this gate asked for the key."""
        clean = self.captured("empty.json")
        self.assertNotIn("Results", clean)
        eng, run_id = self.build(STAGE, self.files(**{"trivy-results.json": clean}))
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        read = {c.id: c.detail for c in verdict.checks if c.ok}
        self.assertEqual(read["cve.unreviewed"], "unreviewed CVEs: {} of 0 reported by trivy")

    def test_the_real_report_with_findings_is_no_go_and_names_them(self):
        report = self.captured("six-in-lodash.json")
        found = [v for r in report["Results"] for v in r["Vulnerabilities"]]
        self.assertEqual(len(found), 6)
        verdict = self.failing(report)
        said = " ".join(verdict.failures)
        self.assertIn("'high': 4", said)
        self.assertIn("'medium': 2", said)
        self.assertIn("CVE-2020-8203", said)
        self.assertIn("lodash", said)

    def test_an_object_that_is_not_a_trivy_report_is_no_go(self):
        """A report is known by what trivy always writes, not by `Results` being there."""
        real = self.captured("six-in-lodash.json")
        without_results = self.captured("empty.json")
        for label, report in (
                ("an empty object", {}),
                ("a list", []),
                ("text", "no vulnerabilities"),
                ("no SchemaVersion", {k: v for k, v in without_results.items() if k != "SchemaVersion"}),
                ("SchemaVersion 1", dict(without_results, SchemaVersion=1)),
                ("no ArtifactType", {k: v for k, v in without_results.items() if k != "ArtifactType"}),
                ("no Trivy", {k: v for k, v in without_results.items() if k != "Trivy"}),
                ("another trivy", trivy(version="0.75.0")),
                ("Results is an object", dict(without_results, Results={})),
                ("Results holds a non-object", dict(without_results, Results=[{"Target": "x"}, "y"])),
                ("a real report by another trivy", dict(real, Trivy={"Version": "0.99.0"})),
        ):
            with self.subTest(report=label):
                self.failing(report)

    def test_a_report_by_the_pinned_trivy_passes_only_its_version_line_alone(self):
        """The version is read from pins.env, so a pin change fails every old report."""
        with mock.patch.object(spec, "load_pins",
                               return_value=dict(spec.load_pins(), TRIVY_VERSION="0.77.0")):
            self.failing(self.captured("empty.json"))


if __name__ == "__main__":
    unittest.main()
