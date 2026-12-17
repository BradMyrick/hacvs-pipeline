"""Stage 2. The old gate iterated the wrong keys of its own input, so no contract
could ever violate a size limit (reproduction R2). Sizes are decided here now,
and so is which contracts count: by the sealed build-info, not by a runner's flag."""
import copy
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

import support
from hacvsp import spec
from hacvsp.gates import stage_02
from support import evaluate
from test_gates import FIXTURES, SHA, forge_text

STAGE = 2
ROOT = Path(__file__).resolve().parents[1]
# As the real build-info records them.
LIMITS = {"optimizer": True, "runs": 200, "via_ir": True, "bytecode_hash": "ipfs",
          "evm_version": "osaka"}
# Where each contract of the real build-info lives (tests/fixtures/forge-1.9.0/build-info.json).
WHERE = {"Counter": "src/Counter.sol", "IRegistry": "src/Counter.sol", "MathLib": "src/Counter.sol",
         "FailingTest": "test/Fail.t.sol", "ERC20Conformance": "test/compliance/ERC20.t.sol"}
# The three of them are under src/, so the gate requires an entry for each.
ON_CHAIN = ("Counter", "IRegistry", "MathLib")

_mb = importlib.util.spec_from_file_location(
    "measure_build", ROOT / "stages" / "02-deterministic-build" / "measure_build.py")
measure = importlib.util.module_from_spec(_mb)
_mb.loader.exec_module(measure)


def contract(runtime=1200, initcode=900, on_chain=True, name="Counter", source=None, **extra):
    """An entry of bytecode-sizes.json as measure_build.py writes it. forge 1.9.0 names
    an artifact by its source file's name alone, so the entry carries the source path."""
    source = WHERE.get(name, f"src/{name}.sol") if source is None else source
    return {"name": name, "artifact": f"out-a/{Path(source).name}/{name}.json", "source": source,
            "on_chain": on_chain, "runtime_bytes": runtime, "initcode_bytes": initcode, **extra}


def sizes(*contracts):
    return {"contracts": list(contracts)}


class Compiler(support.FixtureCase):
    """The compiler of the build, read from the sealed build-info. forge 1.9.0 builds
    with whatever foundry.toml names and fetches a compiler the tools image lacks
    (captured 2026-12-14): solc_version = "0.8.37" was built by 0.8.37 with nothing
    printed, and a pragma only 0.8.29 satisfies was built by 0.8.29 after "installing
    solc version "0.8.29"". Both sealed a build-info naming the other compiler, and
    this gate passed them."""

    def files(self, **replace):
        files = copy.deepcopy(FIXTURES[STAGE]["run"])
        files.update(replace)
        return files

    def verdict(self, files):
        eng, run_id = self.build(STAGE, files)
        return evaluate(eng, STAGE, run_id)

    def check(self, verdict, check_id: str):
        """The one check named `check_id`, which must be there and must have failed."""
        found = [c for c in verdict.checks if c.id == check_id]
        self.assertEqual(len(found), 1, [c.id for c in verdict.checks if not c.ok])
        return found[0]

    @staticmethod
    def built_by(version: str) -> str:
        """The real build-info of the fixture, with solcVersion replaced."""
        text = forge_text("build-info.json")
        assert '"solcVersion":"0.8.38"' in text
        return text.replace('"solcVersion":"0.8.38"', f'"solcVersion":"{version}"')

    def test_the_pinned_compiler_passes_and_is_kept_in_the_verdict(self):
        verdict = self.verdict(self.files())
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        carried = [c["version"] for c in spec.compilers()]
        self.assertEqual(verdict.details["compiler"], {"used": ["0.8.38"], "carried": carried})

    def test_a_compiler_the_image_does_not_carry_is_no_go_and_named(self):
        for version in ("0.8.37", "0.8.29"):
            with self.subTest(version=version):
                verdict = self.verdict(self.files(**{"out/build-info/abc.json": self.built_by(version)}))
                self.assertEqual(verdict.decision(), "NO_GO")
                failed = [c for c in verdict.checks if c.id == "build.compiler"]
                carried = [c["version"] for c in spec.compilers()]
                self.assertEqual([(c.ok, c.detail) for c in failed],
                                 [(False, f"compiled with solc {version}; the tools image "
                                          f"carries {', '.join(carried)}")])
                self.assertEqual(verdict.details["compiler"], {"used": [version], "carried": carried})

    def test_a_build_info_that_records_no_compiler_is_no_go(self):
        built = forge_text("build-info.json").replace('"solcVersion":"0.8.38"', '"solcRemoved":"0.8.38"')
        self.assertNotEqual(built, forge_text("build-info.json"))
        verdict = self.verdict(self.files(**{"out/build-info/abc.json": built}))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("does not record solcVersion", self.check(verdict, "build.compiler").detail)

    def test_two_build_infos_by_different_compilers_are_refused_naming_both(self):
        files = self.files(**{"out/build-info/def.json": self.built_by("0.8.37")})
        verdict = self.verdict(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        carried = ", ".join(c["version"] for c in spec.compilers())
        self.assertEqual(self.check(verdict, "build.compiler").detail,
                         f"compiled with solc 0.8.37, 0.8.38; the tools image carries {carried}")


class Stage2(support.FixtureCase):
    def files(self, *contracts, exact=False, **replace):
        """The good fixture with bytecode-sizes.json replaced. The three on-chain
        contracts of the fixture's build-info are listed unless `exact`."""
        files = copy.deepcopy(FIXTURES[STAGE]["run"])
        named = {c.get("name") for c in contracts}
        listed = list(contracts) if exact else [contract(name=n) for n in ON_CHAIN if n not in named] + list(contracts)
        files["bytecode-sizes.json"] = sizes(*listed)
        files.update(replace)
        return files

    def failing(self, files, **engagement) -> set:
        eng, run_id = self.build(STAGE, files, **engagement)
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "NO_GO", verdict.checks[-3:])
        return {c.id for c in verdict.checks if not c.ok}

    def text(self, files, **engagement) -> str:
        eng, run_id = self.build(STAGE, files, **engagement)
        return " ".join(f"{c.id}: {c.detail}" for c in evaluate(eng, STAGE, run_id).checks if not c.ok)

    def test_a_contract_over_the_runtime_limit_is_no_go(self):
        self.assertIn("bytecode.size_limits", self.failing(self.files(contract(runtime=30000))))

    def test_a_contract_over_the_initcode_limit_is_no_go(self):
        self.assertIn("bytecode.size_limits", self.failing(self.files(contract(initcode=50000))))

    def test_a_test_artifact_over_the_limit_does_not_block(self):
        files = self.files(contract(), contract(runtime=30000, on_chain=False, name="FailingTest"))
        self.assertEqual(self.decision(STAGE, files), "GO")

    def test_exactly_at_the_limits_is_go(self):
        files = self.files(contract(runtime=24576, initcode=49152))
        self.assertEqual(self.decision(STAGE, files), "GO")

    def test_a_contract_without_a_size_is_no_go(self):
        whole = contract()
        no_initcode = {k: v for k, v in whole.items() if k != "initcode_bytes"}
        for bad in (dict(whole, runtime_bytes=None), no_initcode,
                    dict(whole, runtime_bytes="1200"), dict(whole, initcode_bytes=-1)):
            with self.subTest(bad=bad):
                self.assertIn("bytecode.size_limits", self.failing(self.files(bad)))

    def test_nothing_compiled_under_the_source_directories_is_no_go(self):
        files = self.files(contract(on_chain=False, name="FailingTest"), exact=True)
        self.assertIn("bytecode.size_limits", self.failing(files))
        self.assertIn("no contract under the source directories was compiled", self.text(files))

    def test_a_list_that_leaves_out_an_on_chain_contract_is_no_go(self):
        """forge writes an artifact for every contract of the build. A list without
        one would leave its size unchecked."""
        files = self.files(contract(), exact=True)
        self.assertIn("bytecode.size_limits", self.failing(files))
        self.assertIn("has no entry for 2 contract(s) under the source directories: "
                      "IRegistry (src/Counter.sol); MathLib (src/Counter.sol)", self.text(files))

    # ---- which contracts count is decided here, from the sealed build-info ----

    def test_a_flag_that_disagrees_with_the_sealed_build_info_is_no_go(self):
        """The first end-to-end run, 2026-12-14: the runner marked every contract
        on_chain=false, because forge names an artifact without its directory, and
        the gate had nothing to check that against."""
        files = self.files(contract(), contract(name="MathLib", on_chain=False))
        self.assertIn("bytecode.size_limits", self.failing(files))
        self.assertIn("marks MathLib (src/Counter.sol) on_chain=False", self.text(files))
        files = self.files(contract(), contract(name="FailingTest", on_chain=True))
        self.assertIn("bytecode.size_limits", self.failing(files))
        self.assertIn("marks FailingTest (test/Fail.t.sol) on_chain=True", self.text(files))

    def test_an_entry_that_names_no_source_is_no_go(self):
        for label, entry in (("no source", {k: v for k, v in contract().items() if k != "source"}),
                             ("blank source", contract(source=" ")),
                             ("no name", {k: v for k, v in contract().items() if k != "name"})):
            with self.subTest(entry=label):
                files = self.files(contract(), entry)
                self.assertIn("bytecode.size_limits", self.failing(files))
                self.assertIn("names no contract or no source", self.text(files))

    def test_an_entry_for_a_contract_the_build_info_does_not_hold_is_no_go(self):
        files = self.files(contract(), contract(name="Vault"))
        self.assertIn("bytecode.size_limits", self.failing(files))
        self.assertIn("lists Vault at src/Vault.sol, and the sealed build-info holds no such contract",
                      self.text(files))
        files = self.files(contract(), contract(name="FailingTest", source="src/Fail.t.sol"))
        self.assertIn("holds no such contract", self.text(files))

    def test_the_source_directories_come_from_intake(self):
        intake = {"engagement.json": support.config(applicability={"source_dirs": ["test"]})}
        under_src = [contract(on_chain=False) for n in ON_CHAIN]
        tests = [contract(name="FailingTest"), contract(name="ERC20Conformance")]
        files = self.files(*under_src, *tests[:1], contract(name="ERC20Conformance"), exact=True)
        self.assertIn("EIP-170", self.text(self.files(*under_src, dict(tests[0], runtime_bytes=30000),
                                                      tests[1], exact=True), **intake))
        self.assertEqual(self.decision(STAGE, self.files(*under_src, *tests, exact=True), **intake), "GO")
        # The same list under the default directories: the three src/ contracts are marked
        # not on-chain, and the gate names the first.
        self.assertIn("marks Counter (src/Counter.sol) on_chain=False",
                      self.text(self.files(*under_src, *tests, exact=True)))
        # An empty list means the default, as Stage 7 reads it.
        for declared in (["src", ""], "src"):
            with self.subTest(source_dirs=declared):
                intake = {"engagement.json": support.config(applicability={"source_dirs": declared})}
                self.assertIn("intake.source_dirs", self.failing(self.files(contract()), **intake))

    def test_a_build_info_that_holds_no_contracts_cannot_place_any(self):
        data = json.loads(forge_text("build-info.json"))
        del data["output"]["contracts"]
        files = self.files(contract(), **{"out/build-info/abc.json": json.dumps(data)})
        self.assertIn("bytecode.size_limits", self.failing(files))
        self.assertIn("abc.json: output.contracts is missing", self.text(files))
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
        self.assertIn("the sealed build-info cannot be read (see the build.info check)",
                      self.text(files))
        intake = {"engagement.json": support.config(applicability={"source_dirs": "src"})}
        self.assertIn("the intake names no usable source directories (see the intake.source_dirs check)",
                      self.text(self.files(contract()), **intake))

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


class MeasureBuild(unittest.TestCase):
    """stages/02-deterministic-build/measure_build.py, on artifact files in the
    shape forge 1.9.0 writes: named by the source file's name alone, placed by
    `metadata.settings.compilationTarget`."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.out = self.root / "out-a"
        self.out.mkdir()

    def artifact(self, rel, source, name, runtime=395, initcode=439, **extra):
        """One artifact JSON, as forge writes it under out/<File>.sol/<Contract>.json."""
        path = self.out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "deployedBytecode": {"object": "0x" + "00" * runtime},
            "bytecode": {"object": "0x" + "00" * initcode},
            "metadata": {"settings": {"compilationTarget": {source: name}}},
            "abi": [], **extra}))
        return path

    def test_an_artifact_is_placed_by_its_compilation_target_not_by_its_path(self):
        """`out/Counter.sol/Counter.json` does not say whether it came from src/ or test/."""
        self.artifact("Counter.sol/Counter.json", "src/Counter.sol", "Counter")
        self.artifact("Counter.sol/IRegistry.json", "src/Counter.sol", "IRegistry", runtime=0, initcode=0)
        self.artifact("Counter.t.sol/CounterTest.json", "test/unit/Counter.t.sol", "CounterTest")
        self.artifact("Mocks.sol/Mock.sol.json", "src/mocks/Mock.sol", "Mock")
        self.artifact("ForgeCache.sol/ForgeCache.json", "forge-std/src/ForgeCache.sol", "ForgeCache")
        (self.out / "Counter.sol").mkdir(exist_ok=True)
        (self.out / "Counter.sol" / "Counter.metadata.json").write_text('{"metadata": {}}')
        found = measure.contracts(self.out, "out-a", ("src",))
        self.assertEqual([(c["name"], c["source"], c["artifact"], c["on_chain"]) for c in found], [
            ("Counter", "src/Counter.sol", "out-a/Counter.sol/Counter.json", True),
            ("IRegistry", "src/Counter.sol", "out-a/Counter.sol/IRegistry.json", True),
            ("CounterTest", "test/unit/Counter.t.sol", "out-a/Counter.t.sol/CounterTest.json", False),
            ("ForgeCache", "forge-std/src/ForgeCache.sol", "out-a/ForgeCache.sol/ForgeCache.json", False),
            ("Mock", "src/mocks/Mock.sol", "out-a/Mocks.sol/Mock.sol.json", False),
        ])
        self.assertEqual([(c["runtime_bytes"], c["initcode_bytes"]) for c in found[:2]],
                         [(395, 439), (0, 0)])

    def test_the_source_directories_come_from_the_engagement(self):
        self.artifact("A.sol/A.json", "contracts/A.sol", "A")
        self.artifact("B.sol/B.json", "src/B.sol", "B")
        self.assertEqual([c["on_chain"] for c in measure.contracts(self.out, "out-a", ("contracts",))],
                         [True, False])
        for declared, want in ((None, ("src",)), (["contracts", "lib/src/"], ("contracts", "lib/src"))):
            with self.subTest(declared=declared):
                path = self.root / "engagement.json"
                path.write_text(json.dumps({"applicability": {} if declared is None
                                            else {"source_dirs": declared}}))
                self.assertEqual(measure.source_dirs(path), want)
        for bad in ([], ["src", ""], "src", [1]):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "source_dirs is"):
                path = self.root / "engagement.json"
                path.write_text(json.dumps({"applicability": {"source_dirs": bad}}))
                measure.source_dirs(path)

    def test_an_artifact_that_cannot_be_placed_or_sized_is_an_error(self):
        built = {("src/A.sol", "A")}
        for label, extra in (("no compilationTarget", {"metadata": {"settings": {}}}),
                             ("two targets", {"metadata": {"settings": {"compilationTarget":
                                              {"src/A.sol": "A", "src/B.sol": "B"}}}}),
                             ("a blank target", {"metadata": {"settings": {"compilationTarget": {"": "A"}}}}),
                             ("a size that is not hex", {"deployedBytecode": {"object": "395"}}),
                             ("a size that is missing", {"bytecode": {}})):
            with self.subTest(artifact=label):
                path = self.artifact("A.sol/A.json", "src/A.sol", "A", **extra)
                with self.assertRaisesRegex(ValueError, re.escape(path.name)):
                    measure.contracts(self.out, "out-a", ("src",), built)
                path.unlink()
        broken = self.out / "A.sol" / "A.json"
        broken.parent.mkdir(exist_ok=True)
        broken.write_text("{not json")
        with self.assertRaisesRegex(ValueError, "is not JSON"):
            measure.contracts(self.out, "out-a", ("src",), built)
        broken.unlink()
        with self.assertRaisesRegex(ValueError, "holds no contract artifact"):
            measure.contracts(self.out, "out-a", ("src",), built)

    def test_an_artifact_of_forge_itself_is_left_out(self):
        """forge writes `console2.sol/console2.json` into every build: bytecode keys, an
        AST, no metadata, and no source of the project defines it. The run of
        2026-12-14 stopped on it."""
        own = self.out / "console2.sol" / "console2.json"
        own.parent.mkdir(exist_ok=True)
        own.write_text(json.dumps({"abi": [], "ast": {}, "bytecode": {"object": "0x"},
                                   "deployedBytecode": {"object": "0x"}, "id": 1}))
        self.artifact("A.sol/A.json", "src/A.sol", "A")
        self.assertEqual([c["name"] for c in measure.contracts(self.out, "out-a", ("src",))], ["A"])
        with self.assertRaisesRegex(ValueError, re.escape("console2.json")):
            measure.contracts(self.out, "out-a", ("src",), {("src/A.sol", "A"), ("src/console2.sol", "console2")})
        self.assertEqual(measure.held(self.out), set())
        (self.out / "build-info").mkdir(exist_ok=True)
        (self.out / "build-info" / "x.json").write_text(json.dumps(
            {"output": {"contracts": {"src/A.sol": {"A": {}}, "src/B.sol": {"C": {}}}}}))
        self.assertEqual(measure.held(self.out), {("src/A.sol", "A"), ("src/B.sol", "C")})

    def test_count_build_counts_files_and_contracts(self):
        self.artifact("A.sol/A.json", "src/A.sol", "A")
        (self.out / "build-info").mkdir()
        (self.out / "build-info" / "x.json").write_text("{}")
        (self.out / "A.sol" / "A.metadata.json").write_text("{}")
        self.assertEqual(measure.count_build(self.out), {"files": 3, "contracts": 1})

    def test_record_writes_what_the_gate_reads(self):
        self.artifact("A.sol/A.json", "src/A.sol", "A")
        build_info = self.out / "build-info" / "abc.json"
        build_info.parent.mkdir(exist_ok=True)
        build_info.write_text(json.dumps({
            "input": {"settings": {"optimizer": {"enabled": True, "runs": 200}, "viaIR": True,
                                   "metadata": {"bytecodeHash": "ipfs"}, "evmVersion": "osaka"}},
            "output": {"sources": {"src/A.sol": {"ast": {"nodeType": "SourceUnit", "nodes": []}}},
                       "contracts": {"src/A.sol": {"A": {}}}}}))
        second = self.root / "out-b"
        second.mkdir()
        art = self.root / "artifacts"
        engagement = self.root / "engagement.json"
        engagement.write_text(json.dumps({"applicability": {}}))
        out = measure.record(self.root, self.out, second, art, True, engagement)
        self.assertEqual(out, {"contracts": 1, "on_chain": 1, "source_dirs": ["src"]})
        self.assertEqual(json.loads((art / "bytecode-sizes.json").read_text()), {"contracts": [{
            "name": "A", "artifact": "out-a/A.sol/A.json", "source": "src/A.sol", "on_chain": True,
            "runtime_bytes": 395, "initcode_bytes": 439}]})
        self.assertEqual(json.loads((art / "builds.json").read_text()),
                         {"builds": {"out-a": {"files": 2, "contracts": 1},
                                     "out-b": {"files": 0, "contracts": 0}}, "identical": True})
        self.assertEqual((art / "out" / "build-info" / "abc.json").read_text(), build_info.read_text())
        self.assertEqual(json.loads((art / "canonical-ast.json").read_text()),
                         {"sources": {"src/A.sol": {"nodeType": "SourceUnit", "nodes": []}}})
        self.assertEqual(json.loads((art / "compiler-settings.json").read_text()), LIMITS)
        build_info.write_text(json.dumps({"input": {}, "output": {
            "contracts": {"src/A.sol": {"A": {}}}, "sources": {}}}))
        with self.assertRaisesRegex(ValueError, "input.settings is missing"):
            measure.record(self.root, self.out, second, art, True, engagement)
        build_info.write_text(json.dumps({"input": {}, "output": {}}))
        with self.assertRaisesRegex(ValueError, "no build-info file names a contract"):
            measure.record(self.root, self.out, second, art, True, engagement)


if __name__ == "__main__":
    unittest.main()


class SpecAndGate(support.FixtureCase):
    """SPEC's Stage 2 entry, corrected 2026-12-14 for D20 and D63, says what the gate
    checks and no more. A setting the gate reads that SPEC does not name, or a claim
    of the gate's with no check behind it, fails here."""

    def test_the_settings_spec_names_are_the_settings_the_gate_reads(self):
        """SPEC names them as a reader would (optimizer_runs, metadata_hash); the gate
        names what build-info holds (optimizer and runs, bytecode_hash). Both lists
        cover the same settings, and nothing else."""
        spec_names = {"via_ir": ("via_ir",), "optimizer_runs": ("optimizer", "runs"),
                      "metadata_hash": ("bytecode_hash",), "evm_version": ("evm_version",)}
        recorded = spec.load_spec()["stages"][1]["requirements"]["compiler_settings_recorded"]
        self.assertEqual(sorted(recorded), sorted(spec_names))
        self.assertEqual(sorted(name for flat in recorded for name in spec_names[flat]),
                         sorted(flat for flat, _ in stage_02.SETTINGS))

    def test_spec_names_no_setting_the_stage_asserts_and_no_compiler_version(self):
        """D20: the repository's settings are its own. The old entry listed three as
        requirements, which the stage stopped asserting in 45babc1. And the owner
        (2026-12-14): the compiler is whatever docker/pins.env names, so the entry
        names no version of its own."""
        entry = json.dumps(spec.load_spec()["stages"][1])
        self.assertNotIn(spec.load_pins()["SOLC_VERSION"], entry)
        for retired in ("compiler_settings\":", "exact pragma lock", "lock compiler flags", "Hermetic"):
            self.assertNotIn(retired, entry)

    def test_every_claim_of_the_criteria_has_its_check(self):
        eng, run_id = self.build(STAGE, copy.deepcopy(FIXTURES[STAGE]["run"]))
        verdict = evaluate(eng, STAGE, run_id)
        self.assertEqual(verdict.decision(), "GO", verdict.failures)
        ids = {c.id for c in verdict.checks}
        for claim, checks in (("two builds match byte for byte", ("build.twice", "build.reproducible", "build.manifest")),
                              ("no contract over a size limit", ("bytecode.size_limits",)),
                              ("the same compiler settings in every sealed file", ("settings.agree",)),
                              ("the compiler docker/pins.env names", ("build.compiler",))):
            with self.subTest(claim=claim):
                self.assertTrue(set(checks) <= ids, sorted(ids))

