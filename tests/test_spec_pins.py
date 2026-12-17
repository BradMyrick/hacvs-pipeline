"""SPEC's pinned_tool_versions and docker/pins.env name the same versions. A tool
version bump edits both (docs/OPERATIONS.md, Maintenance), and the owner ruled on
2026-12-14 that the compiler is whatever docker/pins.env names and everything else
follows it. make verify holds the two together."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # puts lib/ on sys.path
from hacvsp import spec


def version_pins() -> list[tuple[str, str]]:
    """(tool, pins.env variable) for every version the pins name, for each tool SPEC names
    by one version. The compilers SPEC names by a list, and they have their own tests."""
    named = spec.load_spec()["toolchain_environment"]["pinned_tool_versions"]
    return [(tool, var) for tool, vars_ in spec.TOOL_PIN_VARS.items() if isinstance(named.get(tool), str)
            for var in vars_ if var.endswith("_VERSION") or var == "BASE_KONTROL_TAG"]


def about_lists(found: list[str]) -> list[str]:
    return [f for f in found if f.startswith("pinned_tool_versions.solc ")]


class VersionsFollowThePins(unittest.TestCase):
    def failures(self, **changed: str) -> list[str]:
        with mock.patch.object(spec, "load_pins", return_value=dict(spec.load_pins(), **changed)):
            return spec.verify_concordance()

    def about(self, failures: list[str], tool: str, var: str) -> list[str]:
        return [f for f in failures if f.startswith(f"pinned_tool_versions.{tool} says ")
                and f.endswith(f"in {var}")]

    def test_today_spec_and_the_pins_name_the_same_versions(self):
        failures = [f for f in self.failures() if "pinned_tool_versions." in f]
        self.assertEqual(failures, [])

    def test_a_pin_that_moved_without_spec_fails_verify_and_names_both(self):
        """The owner, 2026-12-14: swap the compilers in the config and everything aligns.
        SPEC is one of the things that has to align, so a pin that moved alone is a
        failure of make verify, naming both lists."""
        said = spec.load_spec()["toolchain_environment"]["pinned_tool_versions"]["solc"]
        self.assertEqual(about_lists(self.failures(SOLC_VERSIONS="0.8.38")),
                         [f"pinned_tool_versions.solc says {said}, and docker/pins.env carries "
                          f"['0.8.38'] in SOLC_VERSIONS: both lists are the same, in the pin's order"])

    def test_a_carried_compiler_spec_does_not_name_fails_verify_naming_both_lists(self):
        """A pin that grew alone: SPEC still names the two it had."""
        said = spec.load_spec()["toolchain_environment"]["pinned_tool_versions"]["solc"]
        said = said[:2]
        changed = json.loads(json.dumps(spec.load_spec()))
        changed["toolchain_environment"]["pinned_tool_versions"]["solc"] = said
        with mock.patch.object(spec, "load_spec", return_value=changed):
            found = spec.verify_concordance()
        self.assertEqual(about_lists(found),
                         [f"pinned_tool_versions.solc says {said}, and docker/pins.env carries "
                          f"{spec.load_pins()['SOLC_VERSIONS'].split()} in SOLC_VERSIONS: both lists "
                          f"are the same, in the pin's order"])

    def test_the_same_compilers_in_another_order_fail_verify(self):
        found = about_lists(self.failures(SOLC_VERSIONS="0.8.38 0.9.0 0.8.39"))
        self.assertEqual(len(found), 1)
        self.assertIn("carries ['0.8.38', '0.9.0', '0.8.39'] in SOLC_VERSIONS", found[0])

    def test_a_spec_that_names_one_compiler_fails_verify(self):
        """SPEC said "0.8.38" alone while the pin carried three: a second copy, compared
        with nothing. A text that names the first is not the list."""
        changed = json.loads(json.dumps(spec.load_spec()))
        changed["toolchain_environment"]["pinned_tool_versions"]["solc"] = "0.8.38"
        with mock.patch.object(spec, "load_spec", return_value=changed):
            found = spec.verify_concordance()
        self.assertEqual(about_lists(found),
                         ["pinned_tool_versions.solc is '0.8.38': the compilers the tools image "
                          "carries are named by a list, the pin's order"])

    def test_a_default_that_is_not_the_first_listed_fails_verify_naming_both(self):
        found = self.failures(SOLC_VERSION="0.9.0")
        self.assertEqual([f for f in found if "SOLC_VERSION" in f],
                         ["docker/pins.env does not name the compilers the tools image carries whole: "
                          "SOLC_VERSION is '0.9.0', and SOLC_VERSIONS lists 0.8.38 first"])

    def test_every_version_the_pins_name_is_held_to_spec(self):
        self.assertGreaterEqual(len(version_pins()), 15)  # fifteen tools by one version, the compilers by a list
        for tool, var in version_pins():
            with self.subTest(tool=tool, pin=var):
                self.assertEqual(len(self.about(self.failures(**{var: "9.9.9"}), tool, var)), 1)

    def test_a_version_with_or_without_its_leading_v_is_the_same_version(self):
        for tool, var in version_pins():
            value = spec.load_pins()[var]
            if not value.lstrip("v")[0].isdigit():
                continue  # a tag such as ubuntu-jammy-1.0.255
            for form in {value, value.lstrip("v"), "v" + value.lstrip("v")}:
                with self.subTest(pin=var, form=form):
                    self.assertEqual(self.about(self.failures(**{var: form}), tool, var), [])

    def test_a_compiler_that_is_only_the_start_of_another_s_name_is_another_compiler(self):
        """"0.8.3" is in "0.8.38" as text, and names another compiler."""
        extra = {"SOLC_0_8_3_COMMIT": "commit.00000000", "SOLC_0_8_3_SHA256": "0" * 64}
        found = about_lists(self.failures(SOLC_VERSIONS="0.8.38 0.8.3", **extra))
        self.assertEqual(len(found), 1)
        self.assertIn("carries ['0.8.38', '0.8.3'] in SOLC_VERSIONS", found[0])

    def test_names_version(self):
        self.assertTrue(spec.names_version("0.8.38", "v0.8.38"))
        self.assertTrue(spec.names_version("runtimeverificationinc/kontrol:ubuntu-jammy-1.0.255 (x)",
                                           "ubuntu-jammy-1.0.255"))
        self.assertFalse(spec.names_version("0.8.38", "0.8.3"))
        self.assertFalse(spec.names_version("0.8.38", "0.8.380"))
        self.assertFalse(spec.names_version("v1.9.0", "1.9"))


class TheCompilersThePinNames(unittest.TestCase):
    """The owner, 2026-12-14: "docker/pins.env is the one place that says which compilers
    the tools image carries" (D65), for the solc pull request (D63). Captured 2026-12-15:
    the release list at binaries.soliditylang.org holds pre-releases beside releases of
    the same version string, so a pin is three numbers and nothing more."""

    def pins(self, **changes):
        pins = dict(spec.load_pins())
        for key, value in changes.items():
            if value is None:
                pins.pop(key, None)
            else:
                pins[key] = value
        return pins

    def refused(self, **changes) -> str:
        with self.assertRaises(ValueError) as caught:
            spec.compilers(self.pins(**changes))
        return str(caught.exception)

    def test_the_table_is_whole_and_the_default_comes_first(self):
        pins = spec.load_pins()
        table = spec.compilers()
        self.assertEqual([c["version"] for c in table], pins["SOLC_VERSIONS"].split())
        self.assertEqual(table[0]["version"], pins["SOLC_VERSION"])
        for comp in table:
            with self.subTest(version=comp["version"]):
                self.assertRegex(comp["sha256"], r"^[0-9a-f]{64}$")
                self.assertRegex(comp["commit"], r"^commit\.[0-9a-f]{8}$")

    def test_no_listed_compiler_is_refused(self):
        self.assertIn("SOLC_VERSIONS", self.refused(SOLC_VERSIONS=""))

    def test_a_pre_release_name_is_refused(self):
        first = spec.load_pins()["SOLC_VERSION"]
        said = self.refused(SOLC_VERSIONS=f"{first} 0.9.0-pre.1")
        self.assertIn("0.9.0-pre.1", said)
        self.assertIn("SOLC_VERSIONS", said)

    def test_a_compiler_listed_without_a_whole_line_is_refused_naming_the_line(self):
        var = "SOLC_" + spec.load_pins()["SOLC_VERSION"].replace(".", "_")
        self.assertIn(f"{var}_COMMIT", self.refused(**{f"{var}_COMMIT": None}))
        self.assertIn(f"{var}_SHA256", self.refused(**{f"{var}_SHA256": None}))
        self.assertIn(f"{var}_SHA256", self.refused(**{f"{var}_SHA256": "f" * 63}))
        self.assertIn(f"{var}_COMMIT", self.refused(**{f"{var}_COMMIT": "release.12345678"}))

    def test_a_default_that_is_not_listed_first_is_refused(self):
        first = spec.load_pins()["SOLC_VERSION"]
        said = self.refused(SOLC_VERSIONS=f"0.8.37 {first}", SOLC_0_8_37_COMMIT="commit.00000000",
                            SOLC_0_8_37_SHA256="0" * 64)
        self.assertIn("SOLC_VERSION is", said)
        self.assertIn("lists 0.8.37 first", said)

    def test_a_compiler_listed_twice_is_refused(self):
        first = spec.load_pins()["SOLC_VERSION"]
        self.assertIn("twice", self.refused(SOLC_VERSIONS=f"{first} {first}"))

    def test_the_two_lines_the_table_replaced_stay_as_a_record(self):
        """A pin is never deleted. SOLC_COMMIT and SOLC_SHA256 were the default's own lines
        until the image build read the table (2026-12-15). They stay as comments, saying
        what the table says, and no reader of the pin sees them."""
        text = (spec.REPO_ROOT / "docker" / "pins.env").read_text()
        default = spec.compilers()[0]
        self.assertIn(f"#   SOLC_COMMIT={default['commit']}\n", text)
        self.assertIn(f"#   SOLC_SHA256={default['sha256']}\n", text)
        for retired in ("SOLC_COMMIT", "SOLC_SHA256"):
            with self.subTest(line=retired):
                self.assertNotIn(f"\n{retired}=", text)
                self.assertNotIn(retired, spec.load_pins())

    def test_spec_names_the_carried_compilers_in_the_pin_s_order(self):
        named = spec.load_spec()["toolchain_environment"]["pinned_tool_versions"]["solc"]
        self.assertEqual(named, [comp["version"] for comp in spec.compilers()])


class InstalledGateVersion(unittest.TestCase):
    """SPEC names the AiWrangler gate's version, and make verify holds it to the installed
    package. On 2026-12-14 SPEC said 0.1.5 with 0.1.6 installed, and nothing compared them.
    The gate has no --version command, so the installed package's manifest is what is read."""

    def install(self, version: str) -> str:
        """A package tree as npm lays it down under a prefix. The path of its command."""
        root = Path(tempfile.mkdtemp()) / "lib" / "node_modules" / "@kodr" / "aiwrangler"
        (root / "dist").mkdir(parents=True)
        (root / "package.json").write_text(json.dumps({"name": "@kodr/aiwrangler", "version": version}))
        exe = root / "dist" / "cli.js"
        exe.write_text("")
        self.addCleanup(shutil.rmtree, root.parents[2], ignore_errors=True)
        return str(exe)

    def failures(self, exe) -> list[str]:
        with mock.patch.object(spec.shutil, "which", return_value=exe):
            return [f for f in spec.verify_concordance() if "aiwrangler" in f.lower()]

    def said(self) -> str:
        return spec.load_spec()["toolchain_environment"]["pinned_tool_versions"]["aiwrangler_mcp"]["version"]

    @unittest.skipUnless(spec.aiwrangler_installed_version(),
                         "no `aiwrangler` on this machine: SPEC's version cannot be checked against "
                         "an install here, and `make verify` says so instead of failing")
    def test_spec_names_the_installed_version(self):
        real = spec.shutil.which("aiwrangler")
        installed = spec.aiwrangler_installed_version()
        self.assertIsNotNone(installed, "the gate is not installed here, so this checkout cannot check SPEC")
        self.assertEqual(self.said(), installed)
        self.assertEqual(self.failures(real), [])

    @unittest.skipUnless(spec.aiwrangler_installed_version(),
                         "no `aiwrangler` on this machine: nothing to count the installed version against")
    def test_spec_names_the_gates_version_once(self):
        """Stage 4's software entry used to repeat it, a second copy inside SPEC."""
        installed = spec.aiwrangler_installed_version()
        self.assertIsNotNone(installed)
        self.assertEqual(json.dumps(spec.load_spec()).count(installed), 1)

    def test_another_installed_version_fails_verify_and_names_both(self):
        found = self.failures(self.install("0.0.1"))
        self.assertEqual(found, [f"pinned_tool_versions.aiwrangler_mcp.version says {self.said()!r}, and "
                                 f"the installed @kodr/aiwrangler is '0.0.1'"])

    def test_no_installed_gate_is_said_and_is_not_a_failure(self):
        """No install is not a wrong version, and no stage gate reads it. Until 2026-12-18
        `make verify` failed on a machine without the gate."""
        notes: list[str] = []
        with mock.patch.object(spec.shutil, "which", return_value=None):
            found = [f for f in spec.verify_concordance(notes) if "aiwrangler" in f.lower()]
        self.assertEqual(found, [])
        self.assertEqual(notes, [f"aiwrangler_mcp {self.said()!r}: no `aiwrangler` on the PATH that leads "
                                 "to its package.json, so its version was not compared"])
        with mock.patch.object(spec.shutil, "which", return_value=None):
            self.assertEqual([f for f in spec.verify_concordance() if "aiwrangler" in f.lower()], [])

    def test_a_command_that_leads_to_no_manifest_of_the_package_is_not_an_installation(self):
        exe = Path(tempfile.mkdtemp()) / "aiwrangler"
        exe.write_text("")
        self.addCleanup(shutil.rmtree, exe.parent, ignore_errors=True)
        with mock.patch.object(spec.shutil, "which", return_value=str(exe)):
            self.assertIsNone(spec.aiwrangler_installed_version())


if __name__ == "__main__":
    unittest.main()
