"""Stage 2. The old gate iterated the wrong keys of its own input, so no contract
could ever violate a size limit (reproduction R2). Sizes are decided here now."""
import copy
import unittest

import support
from support import evaluate
from test_gates import FIXTURES, SHA

STAGE = 2
LIMITS = {"optimizer": True, "runs": 200, "via_ir": True, "bytecode_hash": "ipfs",
          "evm_version": "cancun"}


def contract(runtime=1200, initcode=900, on_chain=True, name="Vault"):
    return {"name": name, "artifact": f"out-a/src/{name}.sol/{name}.json",
            "on_chain": on_chain, "runtime_bytes": runtime, "initcode_bytes": initcode}


def sizes(*contracts):
    return {"contracts": list(contracts)}


class Stage2(support.FixtureCase):
    def files(self, *contracts, **replace):
        files = copy.deepcopy(FIXTURES[STAGE]["run"])
        if contracts:
            files["bytecode-sizes.json"] = sizes(*contracts)
        files.update(replace)
        return files

    def failing(self, files) -> set:
        eng, run_id = self.build(STAGE, files)
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.checks[-3:])
        return {c.id for c in verdict.checks if not c.ok}

    def test_a_contract_over_the_runtime_limit_is_no_go(self):
        self.assertIn("bytecode.size_limits", self.failing(self.files(contract(runtime=30000))))

    def test_a_contract_over_the_initcode_limit_is_no_go(self):
        self.assertIn("bytecode.size_limits", self.failing(self.files(contract(initcode=50000))))

    def test_a_test_artifact_over_the_limit_does_not_block(self):
        files = self.files(contract(), contract(runtime=30000, on_chain=False, name="VaultTest"))
        self.assertEqual(self.decision(STAGE, files), "GO")

    def test_exactly_at_the_limits_is_go(self):
        files = self.files(contract(runtime=24576, initcode=49152))
        self.assertEqual(self.decision(STAGE, files), "GO")

    def test_a_contract_without_a_size_is_no_go(self):
        for bad in ({"runtime_bytes": None, "initcode_bytes": 900}, {"runtime_bytes": 1200},
                    {"runtime_bytes": "1200", "initcode_bytes": 900},
                    {"runtime_bytes": -1, "initcode_bytes": 900}):
            with self.subTest(bad=bad):
                entry = {"name": "Vault", "artifact": "out-a/src/Vault.sol/Vault.json",
                         "on_chain": True, **bad}
                self.assertIn("bytecode.size_limits", self.failing(self.files(entry)))

    def test_nothing_compiled_under_the_source_directories_is_no_go(self):
        self.assertIn("bytecode.size_limits", self.failing(self.files(contract(on_chain=False))))

    def test_builds_that_differ_are_no_go(self):
        one = {"files": 5, "contracts": 1}
        cases = {
            "not identical": {"builds": {"out-a": one, "out-b": one}, "identical": False},
            "different file count": {"builds": {"out-a": one, "out-b": {"files": 4, "contracts": 1}},
                                     "identical": True},
            "one build": {"builds": {"out-a": one}, "identical": True},
            "empty build": {"builds": {"out-a": one, "out-b": {"files": 0, "contracts": 0}},
                            "identical": True},
        }
        for label, builds in cases.items():
            with self.subTest(case=label):
                self.failing(self.files(**{"builds.json": builds}))
        self.failing(self.files(**{"reproducibility.diff": "Files out-a/a and out-b/a differ\n"}))

    def test_missing_compiler_settings_are_no_go(self):
        for key in LIMITS:
            with self.subTest(missing=key):
                settings = {k: v for k, v in LIMITS.items() if k != key}
                self.assertIn("settings.recorded", self.failing(self.files(
                    **{"compiler-settings.json": settings})))

    def test_an_empty_manifest_is_no_go(self):
        self.failing(self.files(**{"reproducible-manifest.sha256": ""}))
        self.failing(self.files(**{"reproducible-manifest.sha256": f"{SHA[:40]}  out-a/x\n"}))

    def test_the_good_fixture_records_its_settings_in_the_details(self):
        eng, run_id = self.build(STAGE, FIXTURES[STAGE]["run"])
        self.assertEqual(evaluate(eng, STAGE, run_id).details["compiler_settings"], LIMITS)


if __name__ == "__main__":
    unittest.main()
