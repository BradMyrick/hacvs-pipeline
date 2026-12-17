"""Each carried compiler's real output, read by the readers the gates use.

The solc pull request (D63, D65). The owner's inventory of 2026-12-14, item 5: "The fixtures
are real output of 0.8.38 and stay bound to it: a new compiler needs new captures, starting
with the SMTChecker output lib/hacvsp/smtchecker.py reads." Captured 2026-12-15 in the tools
image, with no network: every SMTChecker input of tests/fixtures/solc-0.8.38 through solc
0.8.39 and 0.9.0 (tests/fixtures/solc-0.8.39 and solc-0.9.0), and the project of
tests/fixtures/forge-1.9.0 that needs no forge-std, built by forge 1.9.0 with each of the
three (tests/fixtures/forge-1.9.0-by-compiler).

What differs with 0.9.0 is written down in tests/fixtures/solc-0.9.0/README.md and asserted
here. Everything else reads the same as 0.8.38's.
"""
import contextlib
import copy
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import support  # puts lib/ on sys.path
from hacvsp import pipetools, smtchecker, spec

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
OLD = FIX / "solc-0.8.38"
NEW = {"0.8.39": FIX / "solc-0.8.39", "0.9.0": FIX / "solc-0.9.0"}
BY_COMPILER = FIX / "forge-1.9.0-by-compiler"
BMC_NOTICE = ("The BMC engine of the SMTChecker is deprecated and will be removed in a future "
              "release. Please use the CHC engine instead.")
REFUSED = "Invalid model checker engine requested."
BMC_UNAVAILABLE = "BMC analysis was not possible since no SMT solver was found and enabled."
OUTPUTS = sorted(p.name for p in OLD.glob("*.json") if not p.name.endswith(".in.json"))
# The input behind each output: its own name, except the runs that changed only a setting.
INPUT_OF = {name: name[:-len(".json")] + ".in.json" for name in OUTPUTS}
INPUT_OF.update({"smtprobe-nosolver.json": "smtprobe-chc.in.json",      # no z3 on the PATH
                 "smtprobe-bmc-nosolver.json": "smtprobe-bmc.in.json",  # the same
                 "smtprobe-all-nosolver.json": "smtprobe-all.in.json",  # the same
                 "smtprobe-eld.json": "smtprobe-chc.in.json"})          # solvers: ["eld"]
BMC_ALONE = ("smtprobe-bmc.json", "smtprobe-bmc-nosolver.json")
WIDENED = {"pragma solidity >=0.8.28 <0.9.0;": "pragma solidity >=0.8.28 <0.10.0;",
           "pragma solidity ^0.8.20;": "pragma solidity >=0.8.20 <0.10.0;"}
THE_SOURCES = ["src/Counter.sol", "test/Counter.t.sol", "test/Fail.t.sol", "test/Skip.t.sol",
               "test/compliance/ERC20.t.sol"]


def widened(text: str) -> str:
    """A 0.8.38 input as solc 0.9.0 takes it: each pragma that stops at 0.9.0 widened."""
    for narrow, wide in WIDENED.items():
        text = text.replace(narrow, wide)
    return text


def widened_by(text: str) -> int:
    """The characters the widened pragmas add to the sources of an input."""
    return sum((len(wide) - len(narrow)) * text.count(wide) for narrow, wide in WIDENED.items())


class TheSmtcheckerOutput(unittest.TestCase):
    def read(self, directory: Path, name: str) -> dict:
        return smtchecker.parse_output((directory / name).read_text())

    def input_of(self, version: str, output: str) -> str:
        """The input a compiler was given for an output: the 0.8.38 one, or the 0.9.0 one
        kept beside the output where it had to be widened."""
        kept = NEW[version] / INPUT_OF[output]
        return (kept if kept.exists() else OLD / INPUT_OF[output]).read_text()

    def test_each_compiler_has_an_output_for_every_output_of_the_0_8_38_set(self):
        self.assertEqual(len(OUTPUTS), 16)
        for version, directory in NEW.items():
            with self.subTest(version=version):
                self.assertEqual(sorted(p.name for p in directory.glob("*.json")
                                        if not p.name.endswith(".in.json")), OUTPUTS)

    def test_every_directory_says_which_binary_wrote_it(self):
        for compiler in spec.compilers():
            with self.subTest(version=compiler["version"]):
                written = (FIX / f"solc-{compiler['version']}" / "version.txt").read_text()
                self.assertIn(f"Version: {compiler['version']}+{compiler['commit']}.Linux.g++", written)
                self.assertIn("Z3 version 5.5.0", written)

    def test_0_8_39_writes_what_0_8_38_writes(self):
        for name in OUTPUTS:
            with self.subTest(output=name):
                self.assertEqual(self.read(NEW["0.8.39"], name), self.read(OLD, name))

    def test_0_9_0_gives_the_same_verdicts_except_what_is_written_down(self):
        """Three differences. The deprecation notice of the BMC engine is gone from every
        output that carried it. With no solver on the path, 0.9.0 does not report that BMC's
        analysis was not possible. And the byte offsets of a violation moved by the
        characters the widened pragma added to its source: the line is the same. The outputs
        of the bmc engine alone are the compiler's refusal, in the next test."""
        lost_notice, lost_bmc, lost_array = set(), set(), set()
        for name in OUTPUTS:
            if name in BMC_ALONE:
                continue
            with self.subTest(output=name):
                old, new = self.read(OLD, name), self.read(NEW["0.9.0"], name)
                by = widened_by(self.input_of("0.9.0", name))
                moved = copy.deepcopy(new)
                for violation in moved["violations"]:
                    violation["start"] -= by
                    violation["end"] -= by
                if BMC_NOTICE in old["notices"]:
                    lost_notice.add(name)
                if any(entry.startswith(BMC_UNAVAILABLE) for entry in old["solver_unavailable"]):
                    lost_bmc.add(name)
                if new["no_errors_array"]:
                    lost_array.add(name)
                old["notices"] = [notice for notice in old["notices"] if notice != BMC_NOTICE]
                old["solver_unavailable"] = [entry for entry in old["solver_unavailable"]
                                             if not entry.startswith(BMC_UNAVAILABLE)]
                moved["no_errors_array"] = old["no_errors_array"] = False
                self.assertEqual(moved, old)
        self.assertEqual(lost_notice, {"smtprobe-all.json", "cleanprobe-all.json", "counter-all.json",
                                       "smtprobe-all-nosolver.json", "smtprobe-no-such-contract.json",
                                       "stdmath-all.json"})
        self.assertEqual(lost_bmc, {"smtprobe-all-nosolver.json"})
        self.assertEqual(lost_array, {"stdmath-all.json"})

    def test_0_9_0_refuses_the_bmc_engine_alone(self):
        """Its help offers `--model-checker-engine all,chc,none`; asked for bmc, it compiles
        nothing and says so. With `all` its output holds the CHC entries alone: nothing of
        BMC's, and no notice of the engine (the test above)."""
        nothing = {"violations": [], "proved_safe": 0, "solver_unavailable": [], "misconfigured": [REFUSED],
                   "compile_errors": [], "compiler_warnings": 0, "notices": [], "contracts": [], "sources": [],
                   "no_errors_array": False}
        for name in BMC_ALONE:
            with self.subTest(output=name):
                self.assertEqual(self.read(NEW["0.9.0"], name), nothing)
        for directory in (OLD, NEW["0.8.39"]):
            self.assertIn("--model-checker-engine all,bmc,chc,none", (directory / "solc-help.txt").read_text())
        self.assertIn("--model-checker-engine all,chc,none", (NEW["0.9.0"] / "solc-help.txt").read_text())

    def test_a_0_9_0_input_is_the_0_8_38_one_with_its_pragma_widened_and_nothing_else(self):
        self.assertEqual(sorted(set(INPUT_OF.values())), sorted(p.name for p in OLD.glob("*.in.json")))
        for name in sorted(set(INPUT_OF.values())):
            old = (OLD / name).read_text()
            kept = NEW["0.9.0"] / name
            with self.subTest(input=name):
                if widened(old) == old:
                    self.assertFalse(kept.exists(), "an input solc 0.9.0 takes as it is")
                    continue
                self.assertEqual(kept.read_text(), widened(old))
                self.assertEqual(smtchecker.parse_input(kept.read_text()), smtchecker.parse_input(old))


class TheBuildInfo(unittest.TestCase):
    """The AST and the storage layout each compiler writes, read by the tools that read them."""

    def setUp(self):
        self.am, self.ea, self.ld = (pipetools.load(name) for name in ("access-matrix", "event-audit", "layout-diff"))
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.versions = [compiler["version"] for compiler in spec.compilers()]

    def build_info_of(self, version: str) -> Path:
        """One compiler's build-info alone in a directory, as a run leaves it."""
        directory = self.tmp / version
        directory.mkdir(exist_ok=True)
        shutil.copy(BY_COMPILER / version / "build-info.json", directory / "bi.json")
        return directory

    def test_each_build_info_names_its_compiler_and_the_same_files(self):
        for version in self.versions:
            with self.subTest(version=version):
                data = json.loads((BY_COMPILER / version / "build-info.json").read_text())
                self.assertEqual(data["solcVersion"], version)
                self.assertEqual(sorted(data["output"]["sources"]), THE_SOURCES)

    def test_the_access_matrix_is_the_same_from_each_compiler_s_build(self):
        rows = {version: self.am.extract(self.build_info_of(version)) for version in self.versions}
        self.assertEqual(len(rows["0.8.38"]), 9)
        for version in self.versions[1:]:
            with self.subTest(version=version):
                self.assertEqual(rows[version], rows["0.8.38"])

    def test_the_event_audit_is_the_same_from_each_compiler_s_build(self):
        audits = {}
        for version in self.versions:
            out = self.tmp / version / "audit.json"
            with contextlib.redirect_stdout(io.StringIO()):
                status = self.ea.main(["--build-info", str(self.build_info_of(version)), "--out", str(out)])
            self.assertEqual(status, 0)
            audits[version] = json.loads(out.read_text())
        self.assertEqual((audits["0.8.38"]["summary"]["contracts"], len(audits["0.8.38"]["missing_events"])),
                         (12, 1))
        for version in self.versions[1:]:
            with self.subTest(version=version):
                self.assertEqual(audits[version], audits["0.8.38"])

    def test_the_storage_layout_is_alike_and_layout_diff_finds_nothing_between_the_compilers(self):
        layouts = {version: json.loads((BY_COMPILER / version / "storage-layout.json").read_text())
                   for version in self.versions}
        for version in self.versions[1:]:
            with self.subTest(version=version):
                self.assertEqual(layouts[version], layouts["0.8.38"])
                self.assertEqual(self.ld.diff_layouts(layouts["0.8.38"], layouts[version], "Counter"),
                                 {"contract": "Counter", "collisions": [], "gap_issues": []})


if __name__ == "__main__":
    unittest.main()
