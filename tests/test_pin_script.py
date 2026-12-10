"""docker/pin.sh. A pin is evidence that an artifact is what it was frozen as, so
the script that writes pins is held to account without Docker and without a
network: its two functions are read out of the file and run on a copy of
pins.env, with file:// URLs in place of downloads."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import support  # puts lib/ on sys.path
from hacvsp import spec

ROOT = Path(__file__).resolve().parents[1]
PIN_SH = (ROOT / "docker" / "pin.sh").read_text()
PINS = ROOT / "docker" / "pins.env"
BASH = shutil.which("bash")


def function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{.*?^\}}", PIN_SH, re.S | re.M)
    assert match, f"{name}() is not in docker/pin.sh as this test expects"
    return match.group(0)


class PinScript(unittest.TestCase):
    def setUp(self):
        if BASH is None:
            self.skipTest("bash is not installed")
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pins = Path(self._tmp.name) / "pins.env"
        self.pins.write_bytes(PINS.read_bytes())

    def pin_sh(self, body: str) -> str:
        """`body` runs after what pin.sh defines before its first echo, with PINS
        pointing at the copy."""
        script = "\n".join([
            "set -euo pipefail",
            f'PINS="{self.pins}"',
            'FORCE=""',
            "FAILED=0",
            function("update_pin"),
            function("fetch_sha"),
            body,
        ])
        res = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
        return res.stdout + res.stderr

    def line(self, key: str) -> str:
        return next(l for l in self.pins.read_text().splitlines() if l.startswith(key + "="))

    def unpinned(self, key: str) -> None:
        self.pins.write_text(re.sub(rf"^{key}=.*$", f"{key}=UNPINNED", self.pins.read_text(), flags=re.M))

    def test_a_failed_download_freezes_nothing(self):
        """`curl | sha256sum` gives the sha256 of an empty input when curl fails.
        That used to be written as the pin of an artifact nobody had."""
        self.unpinned("NODE_SHA256")
        said = self.pin_sh('update_pin NODE_SHA256 "$(fetch_sha "file:///no-such-file-xyz" 2>/dev/null)"\n'
                           'echo "FAILED=$FAILED"\n')
        self.assertIn("FAILED=1", said)
        self.assertIn("is not a sha256. Nothing was written for it", said)
        self.assertEqual(self.line("NODE_SHA256"), "NODE_SHA256=UNPINNED")

    def test_nothing_but_a_sha256_is_written(self):
        a64, b64 = "a" * 64, "b" * 64
        for value in ("", "sha256:", "SHA256:abc", "not-a-hash", a64[:63], f"sha256:{b64[:63]}"):
            with self.subTest(value=value):
                self.unpinned("TOOLS_IMAGE_DIGEST")
                said = self.pin_sh(f'update_pin TOOLS_IMAGE_DIGEST "{value}" 2>&1\n')
                self.assertIn("is not a sha256. Nothing was written for it", said)
                self.assertEqual(self.line("TOOLS_IMAGE_DIGEST"), "TOOLS_IMAGE_DIGEST=UNPINNED")
        for value in (a64, f"sha256:{b64}"):
            with self.subTest(value=value):
                self.unpinned("TOOLS_IMAGE_DIGEST")
                self.pin_sh(f'update_pin TOOLS_IMAGE_DIGEST "{value}"\n')
                self.assertEqual(self.line("TOOLS_IMAGE_DIGEST"), f"TOOLS_IMAGE_DIGEST={value}")

    def test_a_pinned_key_is_left_alone_without_force(self):
        before = self.line("SOLC_SHA256")
        said = self.pin_sh(f'update_pin SOLC_SHA256 "{"c" * 64}"\n')
        self.assertIn("skip SOLC_SHA256: already pinned", said)
        self.assertEqual(self.line("SOLC_SHA256"), before)

    def test_fetch_sha_hashes_what_a_url_returns(self):
        if shutil.which("curl") is None:
            self.skipTest("curl is not installed")
        target = Path(self._tmp.name) / "artifact.bin"
        target.write_bytes(b"not the real artifact, but a file a URL can return\n")
        import hashlib
        want = hashlib.sha256(target.read_bytes()).hexdigest()
        self.assertEqual(self.pin_sh(f'echo "$(fetch_sha "file://{target}")"\n').strip(), want)
        self.assertEqual(sorted(p.name for p in Path(self._tmp.name).iterdir()),
                         ["artifact.bin", "pins.env"], "fetch_sha left a file behind")

    def test_the_node_artifact_url_is_the_same_in_pin_sh_and_the_dockerfile(self):
        """NODE_VERSION carries its own v. A URL that adds one asks for a release
        that does not exist, and `make pin` would then freeze nothing, or worse."""
        version = spec.load_pins()["NODE_VERSION"]
        self.assertTrue(re.fullmatch(r"v\d+\.\d+\.\d+", version), version)
        want = f"https://nodejs.org/dist/{version}/node-{version}-linux-x64.tar.xz"
        in_pin_sh = re.search(r'^update_pin NODE_SHA256 "\$\(fetch_sha "(.*?)"\)"$', PIN_SH, re.M)
        dockerfile = (ROOT / "docker" / "hacvsp-tools.Dockerfile").read_text()
        in_dockerfile = re.search(r'"(https://nodejs.org/dist/[^"]*)"', dockerfile)
        self.assertEqual(in_pin_sh.group(1).replace("${V_NODE}", version), want)
        self.assertEqual(in_dockerfile.group(1).replace("${NODE_VERSION}", version), want)

    def test_the_dockerfile_takes_its_node_version_from_the_pin(self):
        dockerfile = (ROOT / "docker" / "hacvsp-tools.Dockerfile").read_text()
        compose = (ROOT / "docker" / "compose.yaml").read_text()
        version = spec.load_pins()["NODE_VERSION"]
        self.assertRegex(dockerfile, rf"(?m)^ARG NODE_VERSION={re.escape(version)}$")
        self.assertRegex(dockerfile, rf"(?m)^ARG SOLHINT_VERSION={re.escape(spec.load_pins()['SOLHINT_VERSION'])}$")
        self.assertRegex(dockerfile, r"(?m)^ARG NODE_SHA256=UNPINNED$")
        for arg in ("NODE_VERSION", "NODE_SHA256", "SOLHINT_VERSION"):
            self.assertIn(f"        {arg}: ${{{arg}}}\n", compose)
        self.assertEqual(dockerfile.count("ADERYN"), 0)
        self.assertEqual(compose.count("ADERYN"), 0)


if __name__ == "__main__":
    unittest.main()
