"""The Node artifact docker/pin.sh freezes is the one docker/hacvsp-tools.Dockerfile
downloads, and it is the version docker/pins.env names."""
import re
import unittest
from pathlib import Path

import support  # puts lib/ on sys.path
from hacvsp import spec

ROOT = Path(__file__).resolve().parents[1]
PIN_SH = (ROOT / "docker" / "pin.sh").read_text()
DOCKERFILE = (ROOT / "docker" / "hacvsp-tools.Dockerfile").read_text()
COMPOSE = (ROOT / "docker" / "compose.yaml").read_text()


class NodeArtifact(unittest.TestCase):
    def test_pin_sh_and_the_dockerfile_name_the_same_tarball(self):
        """NODE_VERSION carries its own v. A URL that adds one asks for a release
        that does not exist."""
        version = spec.load_pins()["NODE_VERSION"]
        self.assertTrue(re.fullmatch(r"v\d+\.\d+\.\d+", version), version)
        want = f"https://nodejs.org/dist/{version}/node-{version}-linux-x64.tar.xz"
        in_pin_sh = re.search(r'^update_pin NODE_SHA256 "\$\(fetch_sha "(.*?)"\)"$', PIN_SH, re.M)
        in_dockerfile = re.search(r'"(https://nodejs.org/dist/[^"]*)"', DOCKERFILE)
        self.assertEqual(in_pin_sh.group(1).replace("${V_NODE}", version), want)
        self.assertEqual(in_dockerfile.group(1).replace("${NODE_VERSION}", version), want)

    def test_the_dockerfile_takes_its_versions_from_the_pins(self):
        """A build fed nothing gets the pinned versions and no hash. The hash, and
        the versions again, come from pins.env through compose, as for every
        other artifact."""
        pins = spec.load_pins()
        self.assertRegex(DOCKERFILE, rf"(?m)^ARG NODE_VERSION={re.escape(pins['NODE_VERSION'])}$")
        self.assertRegex(DOCKERFILE, rf"(?m)^ARG SOLHINT_VERSION={re.escape(pins['SOLHINT_VERSION'])}$")
        self.assertRegex(DOCKERFILE, r"(?m)^ARG NODE_SHA256=UNPINNED$")
        for arg in ("NODE_VERSION", "NODE_SHA256", "SOLHINT_VERSION"):
            with self.subTest(arg=arg):
                self.assertIn(f"        {arg}: ${{{arg}}}\n", COMPOSE)
        self.assertEqual((DOCKERFILE.count("ADERYN"), COMPOSE.count("ADERYN")), (0, 0))


if __name__ == "__main__":
    unittest.main()
