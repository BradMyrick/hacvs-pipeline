"""Stage 2. The old gate iterated the wrong keys of its own input, so no contract
could ever violate a size limit (reproduction R2). Sizes are decided here now."""
import copy
import json
import unittest

import support
from support import evaluate
from test_gates import FIXTURES, SHA, forge_text

STAGE = 2
# As the real build-info records them.
LIMITS = {"optimizer": True, "runs": 200, "via_ir": True, "bytecode_hash": "ipfs",
          "evm_version": "osaka"}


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

    def text(self, files) -> str:
        eng, run_id = self.build(STAGE, files)
        return " ".join(f"{c.id}: {c.detail}" for c in evaluate(eng, STAGE, run_id).checks if not c.ok)

    def build_info(self, *path, value):
        """The real build-info with one setting of input.settings replaced."""
        data = json.loads(forge_text("build-info.json"))
        node = data["input"]["settings"]
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        return json.dumps(data)

    def test_compiler_settings_come_from_build_info_not_from_a_file_the_runner_wrote(self):
        """The old gate read them from compiler-settings.json alone."""
        files = self.files(contract())
        del files["compiler-settings.json"]
        eng, run_id = self.build(STAGE, files)
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        self.assertEqual(verdict.details["compiler_settings"], LIMITS)

    def test_a_setting_build_info_does_not_record_is_no_go(self):
        data = json.loads(forge_text("build-info.json"))
        del data["input"]["settings"]["optimizer"]["runs"]
        files = self.files(contract(), **{"out/build-info/abc.json": json.dumps(data)})
        self.assertIn("settings.from_build_info", self.failing(files))
        self.assertIn("abc.json: input.settings does not record optimizer.runs", self.text(files))
        none = self.files(contract(), **{"out/build-info/abc.json": '{"input": {}, "output": {}}'})
        self.assertIn("build.info", self.failing(none))
        self.assertIn("abc.json holds no AST", self.text(none))

    def test_a_build_info_that_holds_no_ast_is_no_go(self):
        """Without --build-info forge still writes a file into out/build-info/.
        The old gate checked only that a file was there."""
        stub = forge_text("build-info-stub.json")
        files = self.files(contract(), **{"out/build-info/abc.json": stub})
        self.assertIn("build.info", self.failing(files))
        self.assertIn("abc.json holds no AST: no output.sources with an ast", self.text(files))
        self.assertIn("without --build-info", self.text(files))

    def test_a_runner_file_that_disagrees_with_build_info_is_no_go(self):
        files = self.files(contract(), **{"compiler-settings.json": dict(LIMITS, runs=999)})
        self.assertIn("settings.runner_file", self.failing(files))
        self.assertIn("runs: 999, where build-info says 200", self.text(files))
        for key in LIMITS:
            with self.subTest(missing=key):
                less = {k: v for k, v in LIMITS.items() if k != key}
                self.assertIn("settings.runner_file", self.failing(self.files(
                    contract(), **{"compiler-settings.json": less})))

    def test_two_build_info_files_must_agree_on_the_settings(self):
        other = json.loads(forge_text("build-info.json"))
        other["input"]["settings"]["viaIR"] = False
        files = self.files(contract(), **{"out/build-info/def.json": json.dumps(other)})
        self.assertIn("settings.agree", self.failing(files))
        self.assertIn("def.json: via_ir is False, not True", self.text(files))

    def test_a_contract_two_files_define_differently_is_no_go(self):
        """One of two sealed files is from an older build."""
        older = json.loads(forge_text("build-info.json"))
        counter = next(n for n in older["output"]["sources"]["src/Counter.sol"]["ast"]["nodes"]
                       if n.get("nodeType") == "ContractDefinition" and n.get("name") == "Counter")
        # The same contract, defined differently: one function has another name.
        next(n for n in counter["nodes"] if n.get("nodeType") == "FunctionDefinition")["name"] = "renamed"
        files = self.files(contract(), **{"out/build-info/old.json": json.dumps(older)})
        self.assertIn("build.info", self.failing(files))
        self.assertIn("is defined in both", self.text(files))

    def test_an_empty_manifest_is_no_go(self):
        self.failing(self.files(**{"reproducible-manifest.sha256": ""}))
        self.failing(self.files(**{"reproducible-manifest.sha256": f"{SHA[:40]}  out-a/x\n"}))

    def test_the_good_fixture_records_its_settings_in_the_details(self):
        """The fixture seals the runner's file too, and it agrees with build-info."""
        eng, run_id = self.build(STAGE, FIXTURES[STAGE]["run"])
        self.assertEqual(evaluate(eng, STAGE, run_id).details["compiler_settings"], LIMITS)


if __name__ == "__main__":
    unittest.main()
