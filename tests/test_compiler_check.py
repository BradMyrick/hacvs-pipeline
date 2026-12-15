"""docker/compiler-check/, executed.

make test has no Docker and no solc, so the image's build proves the tools. What can run
here does: install_compilers.sh with a stub standing in for curl, solcx_lists.py with a stub
standing in for py-solc-x, prove-all.sh with a stub standing in for prove.sh, check_outputs.py
on the real captures of tests/fixtures/compiler-check/ and on what each check refuses, and the
README held to the proof it describes.

The solc pull request (D63, D65). The owner, 2026-12-14: "docker/pins.env is the one place
that says which compilers the tools image carries."
"""
import hashlib
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "docker" / "compiler-check"
INSTALL = CHECK / "install_compilers.sh"
SOLCX = CHECK / "solcx_lists.py"
PROVE_ALL = CHECK / "prove-all.sh"
PROVE_KONTROL = CHECK / "prove-kontrol.sh"
KONTROL = ROOT / "tests" / "fixtures" / "kontrol-1.0.255"
PROVE = CHECK / "prove.sh"
CHECK_OUTPUTS = CHECK / "check_outputs.py"
README = CHECK / "README.md"
CAPTURES = ROOT / "tests" / "fixtures" / "compiler-check"
DOCKERFILE = (ROOT / "docker" / "hacvsp-tools.Dockerfile").read_text()
MIRROR = "https://binaries.soliditylang.org/linux-amd64"
# The three compilers the pin carried when these tests were written: a release of 0.8, the
# one before the newest, and the first 0.9.
TABLE = [("0.8.38", "commit.1835d247"), ("0.8.39", "commit.ce47f2c8"), ("0.9.0", "commit.e1c1dafd")]
COMPILERS = tuple(version for version, _ in TABLE)


def binary_text(said: str) -> str:
    """What stands in for a compiler: a script that prints Version: <said>."""
    return ('#!/bin/sh\n'
            'echo "solc, the solidity compiler commandline interface"\n'
            'echo "Version: ' + said + '.Linux.g++"\n')


# Stands in for curl in the tests of the install: records the URL it was asked for and
# writes what binary_text() says for the version and build the URL names, or STUB_SAYS.
CURL_STUB = textwrap.dedent(r'''
    #!/usr/bin/env python3
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from fakecompiler import binary_text
    args = sys.argv[1:]
    out_at = args.index("-o")
    out, url = args[out_at + 1], args[out_at - 1]
    with open(os.environ["STUB_LOG"], "a") as log:
        log.write(url + "\n")
    said = os.environ.get("STUB_SAYS") or url[url.index("solc-linux-amd64-v") + len("solc-linux-amd64-v"):]
    with open(out, "w") as binary:
        binary.write(binary_text(said))
    os.chmod(out, 0o755)
    ''').lstrip()


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def key(version: str, field: str) -> str:
    return "SOLC_" + version.replace(".", "_") + "_" + field


class InstallCompilers(unittest.TestCase):
    """install_compilers.sh PINS_ENV ROOT, with curl replaced."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.bin / "curl").write_text(CURL_STUB)
        (self.bin / "curl").chmod(0o755)
        (self.bin / "fakecompiler.py").write_text(inspect.getsource(binary_text))
        self.log = self.tmp / "curl.log"
        self.root = self.tmp / "root"
        self.pins = self.tmp / "pins.env"
        self.pins.write_text(self.pin_file())

    @staticmethod
    def pin_file(table=tuple(v for v, _ in TABLE), default="0.8.38", without=(), sha_for=None) -> str:
        lines = [f"SOLC_VERSION={default}", "SOLC_VERSIONS=" + " ".join(table)]
        for version in table:
            build = next(b for v, b in TABLE if v == version)
            lines += [f"{key(version, 'COMMIT')}={build}",
                      f"{key(version, 'SHA256')}={(sha_for or sha256)(binary_text(f'{version}+{build}'))}"]
        return "\n".join(line for line in lines if line.split("=")[0] not in without) + "\n"

    def install(self, **standing_in: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
               "STUB_LOG": str(self.log), **standing_in}
        return subprocess.run(["bash", str(INSTALL), str(self.pins), str(self.root)],
                              env=env, capture_output=True, text=True)

    def placed(self, relative: str) -> bytes:
        return (self.root / relative).read_bytes()

    def test_every_listed_compiler_is_fetched_by_its_build_and_installed_where_the_tools_look(self):
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        for version, build in TABLE:
            want = binary_text(f"{version}+{build}").encode()
            for relative in (f"root/.svm/{version}/solc-{version}", f"root/.solcx/solc-v{version}"):
                with self.subTest(path=relative):
                    self.assertEqual(self.placed(relative), want)
        self.assertEqual(self.log.read_text().splitlines(),
                         [f"{MIRROR}/solc-linux-amd64-v{version}+{build}" for version, build in TABLE])
        self.assertIn("Version: 0.8.38+commit.1835d247", run.stdout)

    def test_the_default_alone_goes_on_the_path(self):
        self.pins.write_text(self.pin_file(default="0.9.0"))
        run = self.install()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(self.placed("usr/local/bin/solc"), binary_text("0.9.0+commit.e1c1dafd").encode())

    def test_a_binary_that_does_not_name_its_listed_version_and_build_is_not_installed(self):
        """The release list holds pre-releases beside releases of the same version string
        (captured 2026-12-15: its first entry named 0.9.0 is 0.9.0-pre.1). Every one of the
        three is made to say what a binary named 0.8.38 might print instead."""
        for said in ("0.8.38-pre.1+commit.1835d247", "0.8.38+commit.00000000", "0.9.0+commit.e1c1dafd"):
            with self.subTest(said=said):
                shutil.rmtree(self.root, ignore_errors=True)
                # The pin holds the hash of what was fetched, as `make pin` records it when a
                # name resolves to another binary: the version check alone is what stops it.
                self.pins.write_text(self.pin_file(sha_for=lambda text: sha256(binary_text(said))))
                run = self.install(STUB_SAYS=said)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("solc 0.8.38: the binary named by", run.stdout)
                self.assertIn("does not print Version: 0.8.38+commit.1835d247", run.stdout)
                self.assertEqual(sorted(path.name for path in self.root.rglob("solc*")), [],
                                 "a binary that named another version was installed")

    def test_a_binary_whose_sha256_is_not_the_pin_s_is_not_installed(self):
        self.pins.write_text(self.pin_file(sha_for=lambda text: "0" * 64 if text == binary_text("0.8.39+commit.ce47f2c8")
                                            else sha256(text)))
        run = self.install()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("solc-0.8.39: FAILED", run.stdout)
        self.assertTrue((self.root / "root/.svm/0.8.38/solc-0.8.38").exists(), "the compilers before it are in")
        self.assertFalse((self.root / "root/.svm/0.8.39").exists())
        self.assertFalse((self.root / "root/.solcx/solc-v0.8.39").exists())

    def test_nothing_is_fetched_until_the_whole_table_is_read(self):
        for missing in ("COMMIT", "SHA256"):
            with self.subTest(line=missing):
                shutil.rmtree(self.root, ignore_errors=True)
                self.log.unlink(missing_ok=True)
                self.pins.write_text(self.pin_file(without=(key("0.9.0", missing),)))
                run = self.install()
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(f"lists solc 0.9.0 and has no line SOLC_0_9_0_{missing} for it", run.stdout)
                self.assertFalse(self.log.exists(), "a compiler was fetched")

    def test_a_default_the_list_does_not_name_stops_before_any_fetch(self):
        self.pins.write_text(self.pin_file(default="0.8.37"))
        run = self.install()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("SOLC_VERSION is 0.8.37, and SOLC_VERSIONS does not list it", run.stdout)
        self.assertFalse(self.log.exists())

    def test_no_compiler_listed_stops_before_any_fetch(self):
        for pins in ("SOLC_VERSION=0.8.38\nSOLC_VERSIONS=\n", "SOLC_VERSIONS=0.8.38\n"):
            with self.subTest(pins=pins.strip()):
                self.pins.write_text(pins)
                run = self.install()
                self.assertNotEqual(run.returncode, 0)
                self.assertFalse(self.log.exists())

    def test_no_path_skips_a_check(self):
        text = INSTALL.read_text()
        for word in ("UNPINNED", "|| true", "WARN"):
            with self.subTest(word=word):
                self.assertNotIn(word, text)
        # The one hash check and the one version check are each inside the install loop.
        loop = text[text.index('for entry in "${table[@]}"'):]
        self.assertEqual(loop.count("sha256sum -c -"), 1)
        self.assertEqual(loop.count('--version | grep -F'), 1)


class SolcxLists(unittest.TestCase):
    """solcx_lists.py PINS_ENV, with py-solc-x replaced. The image definition runs it once,
    with Mythril's own Python and no network, after the compilers are in."""

    def listing(self, carried: str, installed: list[str]) -> subprocess.CompletedProcess:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        pins = tmp / "pins.env"
        pins.write_text(f'SOLC_VERSIONS="{carried}"\n')
        (tmp / "solcx.py").write_text("def get_installed_solc_versions():\n    return " + repr(installed) + "\n")
        env = {**os.environ, "PYTHONPATH": str(tmp), "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.run([sys.executable, "-B", str(SOLCX), str(pins)], env=env,
                              capture_output=True, text=True)

    def test_exactly_the_carried_compilers_pass(self):
        run = self.listing("0.8.38 0.8.39 0.9.0", ["0.9.0", "0.8.38", "0.8.39"])
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.strip(),
                         "py-solc-x lists exactly the compilers the pin carries: 0.8.38, 0.8.39, 0.9.0")

    def test_a_carried_compiler_the_image_lacks_stops_the_build_naming_both_lists(self):
        run = self.listing("0.8.38 0.8.39 0.9.0", ["0.8.39", "0.8.38"])
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stderr.strip(),
                         "py-solc-x lists ['0.8.38', '0.8.39'], and the pin carries ['0.8.38', '0.8.39', '0.9.0']")

    def test_a_compiler_the_pin_does_not_carry_stops_the_build(self):
        """One the image holds and the pin does not name was never checked against a hash."""
        run = self.listing("0.8.38", ["0.8.38", "0.8.29"])
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stderr.strip(),
                         "py-solc-x lists ['0.8.29', '0.8.38'], and the pin carries ['0.8.38']")

    def test_no_carried_compiler_stops_the_build(self):
        run = self.listing("", [])
        self.assertEqual(run.returncode, 1)
        self.assertIn("SOLC_VERSIONS lists no compiler", run.stderr)


class ProveAll(unittest.TestCase):
    """prove-all.sh PINS_ENV, with prove.sh replaced by one that records its compiler."""

    def proving(self, pins: str, fails_for: str = "", script: str = "prove.sh"
                ) -> tuple[subprocess.CompletedProcess, list[str]]:
        """prove-all.sh on a pins file, with the named proof replaced by one that records
        its compiler and fails for `fails_for`. No other proof is beside it."""
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        shutil.copy(PROVE_ALL, tmp / "prove-all.sh")
        (tmp / script).write_text(f'#!/usr/bin/env bash\necho "$1" >> "{tmp}/ran"\n[ "$1" != "{fails_for}" ]\n')
        (tmp / "pins.env").write_text(pins)
        run = subprocess.run(["bash", str(tmp / "prove-all.sh"), str(tmp / "pins.env"), script],
                             capture_output=True, text=True)
        ran = (tmp / "ran").read_text().splitlines() if (tmp / "ran").exists() else []
        return run, ran

    def test_every_listed_compiler_is_proven_in_the_pin_s_order(self):
        for quoted in ("", '"'):
            with self.subTest(quoted=bool(quoted)):
                run, ran = self.proving(f"SOLC_VERSIONS={quoted}0.8.38 0.8.39 0.9.0{quoted}\nSOLC_VERSION=0.8.38\n")
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(ran, ["0.8.38", "0.8.39", "0.9.0"])
                self.assertIn("== every tool did its work with each of: 0.8.38 0.8.39 0.9.0", run.stdout)

    def test_the_proof_of_one_compiler_is_named_and_the_tools_image_s_is_the_default(self):
        """prove.sh for the tools image, prove-kontrol.sh for the Kontrol image."""
        pins = "SOLC_VERSIONS=0.8.38 0.9.0\n"
        for script in ("prove.sh", "prove-kontrol.sh"):
            with self.subTest(script=script):
                run, ran = self.proving(pins, script=script)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(ran, ["0.8.38", "0.9.0"])
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        shutil.copy(PROVE_ALL, tmp / "prove-all.sh")
        (tmp / "pins.env").write_text(pins)
        run = subprocess.run(["bash", str(tmp / "prove-all.sh"), str(tmp / "pins.env")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 1, "with no proof script beside it and none named")
        self.assertIn("a tool could not follow solc 0.8.38 0.9.0", run.stdout)

    def test_a_compiler_a_tool_cannot_follow_stops_the_build_naming_it(self):
        run, ran = self.proving("SOLC_VERSIONS=0.8.38 0.8.39 0.9.0\n", fails_for="0.9.0")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(ran, ["0.8.38", "0.8.39", "0.9.0"], "every compiler is proven, so the log names all that failed")
        self.assertIn("!! a tool could not follow solc 0.9.0: the image is not built", run.stdout)

    def test_a_name_that_is_not_a_release_stops_before_any_is_proven(self):
        run, ran = self.proving('SOLC_VERSIONS="0.8.38 0.9.0-pre.1"\n')
        self.assertEqual(run.returncode, 1)
        self.assertEqual(ran, [])
        self.assertIn("!! SOLC_VERSIONS names '0.9.0-pre.1'", run.stdout)

    def test_no_listed_compiler_stops(self):
        run, ran = self.proving("SOLC_VERSIONS=\n")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(ran, [])


class CheckOutputs(unittest.TestCase):
    """check_outputs.py, as prove.sh calls it: on the real captures of
    tests/fixtures/compiler-check/, and on what each check refuses."""

    def judge(self, what: str, path, arg=None, lib: Path | None = ROOT / "lib") -> subprocess.CompletedProcess:
        cmd = [sys.executable, "-B", str(CHECK_OUTPUTS), what, str(path)] + ([str(arg)] if arg is not None else [])
        env = {k: v for k, v in os.environ.items() if k != "HACVSP_LIB"}
        if lib is not None:
            env["HACVSP_LIB"] = str(lib)
        return subprocess.run(cmd, env={**env, "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, text=True)

    def written(self, report) -> Path:
        """A report in a temporary file, as a tool leaves it."""
        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, scratch, ignore_errors=True)
        path = scratch / "report.json"
        path.write_text(report if isinstance(report, str) else json.dumps(report))
        return path

    def test_the_build_info_reader_refuses_another_compiler_and_no_file(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(self.judge("build-info", td, "0.8.38").stdout.strip(), f"no build-info JSON under {td}")
            (Path(td) / "a.json").write_text(json.dumps({"solcVersion": "0.8.38"}))
            self.assertEqual(self.judge("build-info", td, "0.8.38").returncode, 0)
            (Path(td) / "b.json").write_text(json.dumps({"solcVersion": "0.9.0"}))
            run = self.judge("build-info", td, "0.8.38")
            self.assertEqual((run.returncode, run.stdout.strip()),
                             (1, "the build-info of b.json names another compiler than 0.8.38"))

    def test_the_storage_layout_must_list_the_counter(self):
        self.assertEqual(json.loads((CAPTURES / "storage-layout.json").read_text())["storage"][0]["label"], "number")
        self.assertEqual(self.judge("storage-layout", CAPTURES / "storage-layout.json").returncode, 0)
        for report in ({}, {"storage": []}, {"storage": [{"label": "other"}]}):
            with self.subTest(report=report):
                run = self.judge("storage-layout", self.written(report))
                self.assertEqual((run.returncode, run.stdout.strip()), (1, "the layout lists no `number` of Counter"))

    def test_slither_must_name_the_planted_finding(self):
        """Every result of slither's report carries elements. Only a named finding says it
        found something."""
        real = json.loads((CAPTURES / "slither-suicidal.json").read_text())
        finding = real["results"]["detectors"][0]
        self.assertEqual((real["success"], finding["check"], finding["impact"], finding["elements"][0]["name"],
                          finding["elements"][0]["source_mapping"]["filename_relative"]),
                         (True, "suicidal", "High", "destroy", "src/Probe.sol"))
        self.assertEqual(self.judge("slither", CAPTURES / "slither-suicidal.json").returncode, 0)
        refused = "slither did not report Probe.destroy() (src/Probe.sol) as suicidal"
        elsewhere = json.loads(json.dumps(finding))
        elsewhere["elements"][0]["source_mapping"]["filename_relative"] = "src/Other.sol"
        another = json.loads(json.dumps(finding))
        another.update(check="constable-states", impact="Optimization")
        for name, report, said in (
                ("no detector result", {"success": True, "results": {"detectors": []}}, refused),
                ("a result with elements and no finding", {"success": True, "results": {"detectors": [another]}}, refused),
                ("the finding in another file", {"success": True, "results": {"detectors": [elsewhere]}}, refused),
                ("a report without success", {"results": {"detectors": [finding]}}, "the report does not say success")):
            with self.subTest(report=name):
                run = self.judge("slither", self.written(report))
                self.assertEqual((run.returncode, run.stdout.strip()), (1, said))

    def test_mythril_must_report_both_planted_faults_and_exit_one(self):
        for version in COMPILERS:
            with self.subTest(version=version):
                report = CAPTURES / f"mythril-{version}-probe.json"
                run = self.judge("mythril", report, 1)
                self.assertEqual((run.returncode, run.stdout, run.stderr), (0, "", ""))
                run = self.judge("mythril", report, 0)
                self.assertEqual((run.returncode, run.stdout.strip()),
                                 (1, "mythril exited 0 with 2 issue(s): it exits 1 when it reports one"))

    def test_the_report_mythril_writes_when_it_did_nothing_is_refused(self):
        """The same 47 bytes for a clean contract and for an analysis stopped at once."""
        run = self.judge("mythril", self.written('{"success": true, "error": null, "issues": []}\n'), 0)
        self.assertEqual((run.returncode, run.stdout.strip()), (1, "mythril reported nothing in addUnchecked(), destroy()"))

    def test_a_report_with_one_of_the_two_is_refused_naming_the_other(self):
        real = json.loads((CAPTURES / "mythril-0.9.0-probe.json").read_text())
        for kept, said in (("destroy()", "addUnchecked()"), ("addUnchecked(uint256,uint256)", "destroy()")):
            with self.subTest(kept=kept):
                report = {**real, "issues": [issue for issue in real["issues"] if issue["function"] == kept]}
                run = self.judge("mythril", self.written(report), 1)
                self.assertEqual((run.returncode, run.stdout.strip()), (1, f"mythril reported nothing in {said}"))

    def test_the_smtchecker_must_report_the_counter_s_overflow(self):
        self.assertEqual(self.judge("smtchecker", CAPTURES / "smtchecker-counter.out.json").returncode, 0)
        older = ROOT / "tests" / "fixtures" / "solc-0.8.38"  # real outputs on other sources
        self.assertEqual(self.judge("smtchecker", older / "counter-all.json").returncode, 0,
                         "another real capture, an overflow in a counter")
        for name in ("smtprobe-chc", "cleanprobe-all", "mythprobe-none"):
            with self.subTest(report=name):
                run = self.judge("smtchecker", older / f"{name}.json")
                self.assertEqual((run.returncode, run.stdout.strip()),
                                 (1, "the SMTChecker reported no overflow in src/Counter.sol"))
        for name in ("smtprobe-nosolver", "smtprobe-bmc-nosolver", "smtprobe-all-nosolver"):
            with self.subTest(report=name):
                run = self.judge("smtchecker", older / f"{name}.json")
                self.assertEqual((run.returncode, run.stdout.strip()),
                                 (1, "no solver was found, or the checker was misconfigured"))

    def test_the_smt_input_gives_the_checker_arithmetic_to_check(self):
        """On a contract with nothing to check the SMTChecker reports nothing and exits 0."""
        run = subprocess.run([sys.executable, "-B", str(CHECK / "smt_input.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        data = json.loads(run.stdout)
        self.assertEqual(data["settings"]["modelChecker"]["engine"], "chc")
        self.assertEqual(data["settings"]["modelChecker"]["solvers"], ["z3"])
        self.assertEqual(sorted(data["settings"]["modelChecker"]["targets"]),
                         ["assert", "divByZero", "overflow", "underflow"])
        self.assertEqual(list(data["sources"]), ["src/Counter.sol"])
        self.assertTrue((CHECK / "src" / "Counter.sol").exists())

    def test_kontrol_build_must_succeed(self):
        self.assertEqual(self.judge("kontrol-build", KONTROL / "build.log").returncode, 0)
        run = self.judge("kontrol-build", KONTROL / "build-fail.log")
        self.assertEqual(run.returncode, 1)
        self.assertIn("kontrol build did not succeed: Couldn't forge build!", run.stdout)

    def test_kontrol_prove_must_print_one_passing_line_for_the_proof(self):
        counted = "kontrol prove counted failure nodes: 1 Failure nodes. (0 pending and 1 failing)"
        for name in ("prove-holds", "prove-iter2", "prove-with-stale"):
            with self.subTest(log=name):
                run = self.judge("kontrol-prove", KONTROL / f"{name}.log")
                self.assertEqual((run.returncode, run.stdout, run.stderr), (0, "", ""))
        for name, said in (
                ("prove-breaks", counted), ("prove-two", counted),
                ("prove-pending", "kontrol prove printed no single passing line for test_Proof_setThenRead: "
                                  "FAILED test%VacuityProbe.testProof_loop(uint256):0"),
                ("prove-again", "kontrol prove printed no single passing line for test_Proof_setThenRead: "
                                "PASSED test%ProofProbe.testProof_setThenRead(uint256):0"),
                ("prove-none", "kontrol prove printed no single passing line for test_Proof_setThenRead: nothing"),
                ("prove-fail", counted)):
            with self.subTest(log=name):
                run = self.judge("kontrol-prove", KONTROL / f"{name}.log")
                self.assertEqual((run.returncode, run.stdout.strip()), (1, said))

    def test_the_readers_need_the_pipeline_s_lib_and_refuse_what_they_cannot_read(self):
        run = self.judge("mythril", CAPTURES / "mythril-0.8.38-probe.json", 1, lib=None)
        self.assertEqual(run.returncode, 1)
        self.assertIn("HACVSP_LIB does not name the pipeline's lib/", run.stdout)
        for what in ("mythril", "smtchecker"):
            with self.subTest(what=what):
                run = self.judge(what, self.written("not a report\n"), 1)
                self.assertEqual(run.returncode, 1)
                self.assertTrue(run.stdout.strip())
        run = self.judge("slither", self.written("not a report\n"))
        self.assertEqual(run.returncode, 1)
        self.assertIn("the report could not be read as slither", run.stdout)
        run = self.judge("no-such-check", CAPTURES / "storage-layout.json")
        self.assertEqual((run.returncode, run.stdout.strip()),
                         (2, "check_outputs.py knows no check named 'no-such-check'"))


class TheReadmeNamesWhatTheProofDoes(unittest.TestCase):
    """The image definition says of this directory: "Its README says what each of the eleven
    checks refuses"."""

    def test_the_eleven_checks_are_the_proof_s_and_the_definition_s(self):
        checks = README.read_text().split("## The eleven checks")[1].split("\n## ")[0]
        rows = re.findall(r"(?m)^\| (\d+) \|", checks)
        self.assertEqual(rows, [str(n) for n in range(1, 12)])
        self.assertEqual(len(re.findall(r'\bneed "', PROVE.read_text())), 11)
        self.assertIn("eleven checks", DOCKERFILE)

    def test_the_proof_runs_every_tool_the_stages_run(self):
        proof = PROVE.read_text()
        for tool in ("forge build --build-info --ast --force", "forge test", "forge inspect Counter storage-layout",
                     "slither . ", "myth analyze src/Probe.sol --solv", "--standard-json",
                     "echidna . --contract PropertyCounter", "medusa fuzz --config medusa.json",
                     "hevm test --prefix test_Proof"):
            with self.subTest(tool=tool):
                self.assertIn(tool, proof)

    def test_every_report_is_judged_by_the_one_file(self):
        """A judgement of a report written in the proof itself could drift from the one the
        tests run."""
        judged = re.findall(r'(?m)^why="\$\(judge (\S+)', PROVE.read_text())
        self.assertEqual(judged, ["build-info", "storage-layout", "slither", "mythril", "smtchecker"])

    def test_the_kontrol_proof_judges_its_logs_through_the_same_file_and_turns_the_profile_off(self):
        """Kontrol's profile fetch fails with no network and prints a traceback; Stage 12
        turns it off (lib/hacvsp/docker.py)."""
        proof = PROVE_KONTROL.read_text()
        self.assertEqual(re.findall(r'(?m)^why="\$\(judge (\S+)', proof),
                         ["build-info", "kontrol-build", "kontrol-prove"])
        self.assertIn("export KPROFILE_TELEMETRY_DISABLED=true", proof)
        self.assertIn('kontrol prove --match-test "test_Proof*" --workers 1', proof)
        self.assertIn("Traceback (most recent call last)", proof)
        self.assertIn('rm -rf "$WORK" /tmp/kore-rpc-booster-*', proof, "what the tools wrote in /tmp leaves")
        self.assertIn('rm -f "$HOME/.foundry/cache/signatures"; rmdir "$HOME/.foundry/cache"', proof,
                      "forge's list of compiler checksums, written during the proof, leaves with it")
        self.assertNotIn('rmdir "$HOME/.foundry"', proof, "the base image's own foundry install stays")
        self.assertIn("prove-kontrol.sh", (ROOT / "docker" / "kontrol.Dockerfile").read_text())

    def test_the_proof_builds_as_stage_11_does(self):
        """Captured 2026-12-15: forge 1.9.0's dynamic test linking rewrites a test's `new`
        into a cheat code hevm 0.58.0 does not know, and a proof that holds then fails."""
        self.assertIn("export FOUNDRY_DYNAMIC_TEST_LINKING=false", PROVE.read_text())


if __name__ == "__main__":
    unittest.main()
