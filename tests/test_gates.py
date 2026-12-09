"""Every migrated gate, on a good fixture, a missing artifact and an unparseable
artifact, plus the paths a stage takes before its own commit.

`parsed` lists the artifacts a gate reads. `optional` lists fixture artifacts the
gate does not require. Each evaluator that lands extends its entry here.
"""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import support
from hacvsp import gatecore, main as cli
from support import COMMIT, Engagement, evaluate, failed_ids

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable

SHA = "a" * 64
NO_DEPENDENCIES = {"npm": False, "npm_dependencies": 0, "cargo": False, "submodules": 0,
                   "lockfiles": [], "dependency_roots": False}

FIXTURES = {
    1: {
        "run": {
            "sbom.cyclonedx.json": {"bomFormat": "CycloneDX", "specVersion": "1.5",
                                    "version": 1, "components": []},
            "trivy-results.json": {"SchemaVersion": 2, "ArtifactName": "dir:.", "Results": []},
            "submodule-status.txt": "",
            "manifests.json": dict(NO_DEPENDENCIES, dependency_roots=True,
                                   lockfiles=["foundry.toml"]),
            "dependency-checksums.sha256": f"{SHA}  foundry.toml\n",
        },
        "parsed": ["trivy-results.json", "manifests.json", "sbom.cyclonedx.json"],
    },
    2: {
        "run": {
            "bytecode-sizes.json": {"contracts": [
                {"name": "Vault", "artifact": "out-a/src/Vault.sol/Vault.json",
                 "on_chain": True, "runtime_bytes": 1200, "initcode_bytes": 900}]},
            "builds.json": {"builds": {"out-a": {"files": 5, "contracts": 1},
                                       "out-b": {"files": 5, "contracts": 1}}, "identical": True},
            "reproducibility.diff": "",
            "canonical-ast.json": {"sources": {"src/Vault.sol": {"id": 1}}},
            "reproducible-manifest.sha256": f"{SHA}  out-a/src/Vault.sol/Vault.json\n",
            "compiler-settings.json": {"optimizer": True, "runs": 200, "via_ir": True,
                                       "bytecode_hash": "ipfs", "evm_version": "cancun"},
            "out/build-info/abc.json": {"input": {}, "output": {"sources": {}}},
        },
        "parsed": ["bytecode-sizes.json", "builds.json", "canonical-ast.json",
                   "compiler-settings.json"],
    },
    4: {
        "run": {
            "EVENT_EMISSION_AUDIT.json": {
                "summary": {"contracts": 1, "functions_audited": 3, "critical_writes": 1,
                            "missing_event_failures": 0, "indexing_warnings": 0, "suppressed": 0},
                "missing_events": [], "indexing_warnings": [],
                "mutation_graph": {"src/Vault.sol::Vault": {}}, "suppressed": []},
        },
        "parsed": ["EVENT_EMISSION_AUDIT.json"],
    },
    5: {
        "run": {
            "storage-layouts-current/Vault.json": {"storage": []},
            "initializer-check.json": {"checked": 0, "issues": [], "initializable_contracts": []},
            "diamond-selector-check.json": {"contracts_scanned": 1, "selectors": {},
                                            "collisions": []},
            "storage-baseline-manifest.json": {"baseline_commit": None, "contracts": {}},
        },
        "parsed": ["initializer-check.json", "diamond-selector-check.json",
                   "storage-baseline-manifest.json"],
    },
}
MIGRATED = sorted(FIXTURES)
UNMIGRATED = [n for n in range(1, 15) if n not in FIXTURES]

# Evidence in today's layout, each with a defect that used to pass: fixed paths,
# no run record, and for Stage 2 a contract over the size limit.
LEGACY = {
    1: {"sbom.cyclonedx.json": {}, "dependency-checksums.sha256": "x\n",
        "dependency-summary.json": {"submodule_issues": 0, "floating_dependencies": 0,
                                    "trivy": {"critical": 0, "high": 0, "medium": 0, "total": 0},
                                    "suppressed": []}},
    2: {
        "bytecode-sizes.json": {
            "sizes": {"out-a/src/Vault.sol/Vault.json": {
                "runtime_bytes": 30000, "initcode_bytes": 100,
                "eip170_violation": True, "eip3860_violation": False}},
            "on_chain_violations": {"out-a/src/Vault.sol/Vault.json": {}},
            "test_artifact_violations_informational": {}},
        "canonical-ast.json": {"sources": {"src/Vault.sol": {"id": 1}}},
        "reproducible-manifest.sha256": "x\n", "reproducibility.diff": "",
    },
    4: {"EVENT_EMISSION_AUDIT.json": {"summary": {"missing_event_failures": 0,
                                                 "indexing_warnings": 0},
                                     "missing_events": [], "indexing_warnings": []}},
    5: {"storage-layouts-current/Vault.json": {"storage": []},
        "initializer-check.json": {"checked": 0, "issues": []},
        "diamond-selector-check.json": {"duplicates": []}},
}


class GateFixtures(support.FixtureCase):
    def engagement(self, stage: int, files: dict | None = None):
        return self.build(stage, files if files is not None else FIXTURES[stage]["run"])

    def test_good_fixture_is_go(self):
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                eng, run_id = self.engagement(stage)
                verdict = evaluate(eng, stage, run_id)
                self.assertEqual(verdict.decision(), "GO", verdict.failures)
                self.assertEqual(verdict.run_id, run_id)

    def test_missing_artifact_is_no_go(self):
        for stage in MIGRATED:
            for rel in FIXTURES[stage]["run"]:
                if rel in FIXTURES[stage].get("optional", ()):
                    continue
                with self.subTest(stage=stage, missing=rel):
                    files = {k: v for k, v in FIXTURES[stage]["run"].items() if k != rel}
                    eng, run_id = self.engagement(stage, files)
                    verdict = evaluate(eng, stage, run_id)
                    self.assertEqual(verdict.decision(), "NO_GO", rel)
                    # a directory artifact is reported under its prefix
                    named = " ".join(verdict.failures)
                    self.assertTrue(rel in named or rel.rsplit("/", 1)[0] + "/" in named,
                                    verdict.failures)

    def test_unparseable_artifact_is_no_go(self):
        for stage in MIGRATED:
            for rel in FIXTURES[stage]["parsed"]:
                with self.subTest(stage=stage, corrupt=rel):
                    files = dict(FIXTURES[stage]["run"])
                    files[rel] = b"{not json"
                    eng, run_id = self.engagement(stage, files)
                    verdict = evaluate(eng, stage, run_id)
                    self.assertEqual(verdict.decision(), "NO_GO", rel)
                    self.assertTrue(any(rel in f for f in verdict.failures), verdict.failures)

    def test_a_results_file_with_a_non_json_line_is_no_go(self):
        """The skipped line could be the one that reported a failure."""
        files = dict(FIXTURES[4]["run"])
        files["indexing.ndjson"] = '{"ok": true}\nwarning\n'
        eng, run_id = self.build(4, files)
        with self.assertRaises(support.ev.EvidenceError) as caught:
            support.ev.open_run(eng.dir, 4, run_id).ndjson("indexing.ndjson")
        self.assertIn("line 2 is not JSON", str(caught.exception))

    def test_a_missing_summary_field_is_no_go(self):
        """A field the gate reads must be there. None of its defaults may stand in."""
        shapes = [
            (1, "manifests.json", ("submodules",)),
            (1, "trivy-results.json", ("Results",)),
            (2, "builds.json", ("builds", "out-b")),
            (2, "bytecode-sizes.json", ("contracts",)),
            (4, "EVENT_EMISSION_AUDIT.json", ("missing_events",)),
            (5, "initializer-check.json", ("initializable_contracts",)),
        ]
        for stage, rel, path in shapes:
            with self.subTest(stage=stage, field=".".join(path)):
                files = copy.deepcopy(FIXTURES[stage]["run"])
                node = files[rel]
                for key in path[:-1]:
                    node = node[key]
                del node[path[-1]]
                self.assertEqual(self.decision(stage, files), "NO_GO")

    def test_no_run_is_no_go(self):
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                eng = Engagement(self.root / f"none-{stage}")
                verdict = evaluate(eng, stage)
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertEqual(verdict.checks[0].id, "run.open")

    def test_legacy_fixed_path_evidence_is_no_go(self):
        """The reproduction: hand-written files at the old fixed paths, no tool run,
        no run record. On main these pass. A migrated gate must refuse every one."""
        eng = Engagement(self.root / "legacy")
        for files in LEGACY.values():
            for rel, content in files.items():
                eng.write(f"artifacts/{rel}", content)
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                verdict = evaluate(eng, stage)
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertEqual(verdict.checks[0].id, "run.open")

    def test_a_stage_without_an_evaluator_cannot_pass(self):
        """Until its own commit a stage keeps its old gate, and the run-scoped core
        refuses it by name. Nothing can route around that with a sealed run."""
        for stage in UNMIGRATED:
            with self.subTest(stage=stage):
                eng, run_id = self.build(stage, {"x.json": {}})
                self.assertFalse(gatecore.has_evaluator(stage))
                verdict = evaluate(eng, stage, run_id)
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertIn(f"stage.{stage:02d}.evaluator", failed_ids(verdict))

    def test_the_cli_sends_a_stage_without_an_evaluator_to_its_old_gate(self):
        """Transitional, and true only while Stage 6 is unmigrated. It goes with
        the legacy dispatch."""
        if gatecore.has_evaluator(6):
            self.skipTest("Stage 6 has an evaluator")
        eng = Engagement(self.root / "old-gate")
        eng.write("artifacts/compliance-summary.json", {"passed_all": True, "total": 1})
        self.assertEqual(cli._gate_eval(eng.dir, 6)["decision"], "GO")

    def test_gate_entry_point_prints_the_verdict(self):
        eng, run_id = self.engagement(4)
        entry = next((ROOT / "stages").glob("04-*/gate.py"))
        res = subprocess.run([PY, "-B", str(entry), "--engagement-dir", str(eng.dir),
                              "--run", run_id], capture_output=True, text=True)
        self.assertEqual(res.stderr, "")
        out = json.loads(res.stdout)
        self.assertEqual(out["run_id"], run_id)
        self.assertEqual(sorted(out), ["checks", "decision", "details", "dry_run",
                                      "evidence", "failures", "run_id", "warnings"])
        self.assertEqual(res.returncode, 0 if out["decision"] == "GO" else 1)
        missing = subprocess.run([PY, "-B", str(entry), "--engagement-dir", str(eng.dir),
                                  "--run", "19990101T000000Z-s04-000000"],
                                 capture_output=True, text=True)
        self.assertEqual(missing.returncode, 1)
        self.assertEqual(json.loads(missing.stdout)["decision"], "NO_GO")


if __name__ == "__main__":
    unittest.main()
