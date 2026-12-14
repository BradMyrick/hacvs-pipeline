"""docker/hacvsp-tools.Dockerfile, read as text, and what it is fed.

make test has no Docker, so what is checked here is the words of the build. The
build itself is the proof that they hold: one that ran on 2026-12-11 in a rootless
daemon is what found two of the faults these tests now name.
"""
import json
import re
import unittest
from pathlib import Path

import support  # puts lib/ on sys.path
from hacvsp import spec

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "docker" / "hacvsp-tools.Dockerfile").read_text()
PIN_SH = (ROOT / "docker" / "pin.sh").read_text()
COMPOSE = (ROOT / "docker" / "compose.yaml").read_text()
LOCK = json.loads((ROOT / "docker" / "solhint" / "package-lock.json").read_text())
WHEEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._]*-[0-9][A-Za-z0-9.+]*(-[a-z0-9_]+){3}\.whl$")


def run_blocks() -> list[str]:
    """Every RUN instruction, from its keyword to the next line that starts a
    comment or another instruction."""
    return re.findall(r"(?ms)^RUN (.*?)(?=^\S|\Z)", DOCKERFILE)


def shell_vars(block: str) -> dict:
    return dict(re.findall(r'(\w+)="([^"]*)"', block))


def expand(text: str, values: dict) -> str:
    """Until nothing is left to replace: one variable can hold another."""
    for _ in range(len(values) + 1):
        newer = text
        for name, value in values.items():
            newer = newer.replace("${" + name + "}", value)
        if newer == text:
            return text
        text = newer
    return text


class Ownership(unittest.TestCase):
    """npm and tar, run as root, keep the owner recorded inside what they unpack.
    A tarball can name any number (eth-scribble's names 1799927188), and a file
    owned outside a daemon's range of IDs makes the image impossible to unpack on
    a rootless daemon. The owner's image of 2026-12-11 could not start in one."""

    def test_every_tar_extraction_takes_no_owner_from_the_archive(self):
        tars = [m.group(0) for block in run_blocks() for m in re.finditer(r"\btar\s+(?:-\S+\s*)+", block)]
        self.assertGreaterEqual(len(tars), 4, "the Dockerfile extracts release tarballs")
        for tar in tars:
            with self.subTest(tar=tar.strip()):
                self.assertIn("--no-same-owner", tar)

    def test_every_npm_install_run_as_root_hands_its_files_to_root(self):
        installs = [(i, m.group(0)) for i, block in enumerate(run_blocks())
                    for m in re.finditer(r"npm (?:install|ci)\b[^;]*", block)]
        self.assertGreaterEqual(len(installs), 2)
        for i, install in installs:
            block = run_blocks()[i]
            prefix = re.search(r"--prefix (\S+)", install)
            target = prefix.group(1) if prefix else "/usr/local/lib/node_modules"
            chowns = [(m.start(), m.group(1)) for m in re.finditer(r"chown -R 0:0 ([^;]+)", block)]
            with self.subTest(install=install.strip()[:60]):
                self.assertTrue(any(target in path and at > block.index(install) for at, path in chowns),
                                f"no chown -R 0:0 of {target} follows it in the same RUN")


class Z3(unittest.TestCase):
    """z3 is the wheel of its release: its Linux binary needs glibc 2.43 and
    bookworm has 2.36."""

    def pins(self) -> dict:
        return spec.load_pins()

    def test_pin_sh_and_the_dockerfile_name_the_same_wheel(self):
        values = dict(self.pins(), **shell_vars(DOCKERFILE))
        in_dockerfile = re.search(r'"(https://github\.com/Z3Prover/z3/[^"]*)"', DOCKERFILE).group(1)
        in_pin_sh = re.search(r'^update_pin Z3_SHA256 "\$\(fetch_sha "(.*?)"\)"$', PIN_SH, re.M).group(1)
        want = (f"https://github.com/Z3Prover/z3/releases/download/z3-{self.pins()['Z3_VERSION']}/"
                f"z3_solver-{self.pins()['Z3_VERSION']}.0-py3-none-manylinux_2_27_x86_64.whl")
        self.assertEqual(expand(in_dockerfile, values), want)
        self.assertEqual(expand(in_pin_sh, {"V_Z3": self.pins()["Z3_VERSION"]}), want)

    def test_the_wheel_keeps_its_whole_name(self):
        """pip installs a wheel from disk only under its whole name. The first
        build saved it as z3.whl and pip refused it."""
        block = next(b for b in run_blocks() if "Z3Prover" in b)
        var, name = next((k, v) for k, v in shell_vars(block).items() if v.endswith(".whl"))
        self.assertRegex(expand(name, self.pins()), WHEEL_NAME)
        self.assertIn(f'-o "/tmp/${{{var}}}"', block)
        self.assertIn(f'pip install --no-cache-dir --no-index "/tmp/${{{var}}}"', block)

    def test_the_executable_is_linked_from_where_the_wheel_puts_it(self):
        """The wheel carries z3 as a data file, and a data file lands under the
        venv's prefix. A second build linked site-packages/z3/bin/z3, which the
        wheel does not have, and `z3 --version` was not found."""
        self.assertIn("test -x /opt/venv-z3/bin/z3", DOCKERFILE)
        self.assertIn("ln -s /opt/venv-z3/bin/z3 /usr/local/bin/z3", DOCKERFILE)
        self.assertNotIn("site-packages/z3/bin", DOCKERFILE)

    def test_the_build_takes_z3_from_the_pins(self):
        pins = self.pins()
        self.assertRegex(DOCKERFILE, rf"(?m)^ARG Z3_VERSION={re.escape(pins['Z3_VERSION'])}$")
        self.assertRegex(DOCKERFILE, r"(?m)^ARG Z3_SHA256=UNPINNED$")
        for arg in ("Z3_VERSION", "Z3_SHA256"):
            with self.subTest(arg=arg):
                self.assertIn(f"        {arg}: ${{{arg}}}\n", COMPOSE)
        self.assertRegex(pins["Z3_SHA256"], r"^[0-9a-f]{64}$")
        self.assertEqual(spec.load_spec()["toolchain_environment"]["pinned_tool_versions"]["z3"], pins["Z3_VERSION"])


class SolhintLock(unittest.TestCase):
    """Solhint is installed by npm ci from docker/solhint/, so that a rebuild
    cannot resolve its packages differently from the last one."""

    def test_the_lock_names_solhint_at_the_pinned_version_and_hashes_every_package(self):
        version = spec.load_pins()["SOLHINT_VERSION"]
        packages = {k: v for k, v in LOCK["packages"].items() if k}
        self.assertEqual(LOCK["packages"][""]["dependencies"], {"solhint": version})
        self.assertEqual(packages["node_modules/solhint"]["version"], version)
        self.assertGreater(len(packages), 1)
        for path, package in packages.items():
            with self.subTest(package=path):
                self.assertTrue(package.get("integrity", "").startswith("sha512-"), "no hash")
                self.assertEqual(package.get("resolved", "").split("/")[2], "registry.npmjs.org")

    def test_the_dockerfile_installs_from_the_lock_and_points_the_launcher_where_it_lands(self):
        self.assertIn("COPY docker/solhint/package.json docker/solhint/package-lock.json /opt/solhint/", DOCKERFILE)
        # The pinned Node's npm starts with whatever `node` comes first on the
        # path. A build ran it on Debian's Node 18, which npm 11 does not support.
        block = next(b for b in run_blocks() if "npm ci --prefix /opt/solhint" in b)
        self.assertLess(block.index('export PATH="/opt/node/bin:${PATH}"'), block.index("npm ci --prefix /opt/solhint"))
        self.assertIn('test "$(command -v node)" = /opt/node/bin/node', block)
        self.assertNotIn('npm install -g --prefix /opt/solhint', DOCKERFILE)
        self.assertIn("exec /opt/node/bin/node /opt/solhint/node_modules/solhint/solhint.js", DOCKERFILE)
        self.assertIn('test "$(solhint --version)" = "${SOLHINT_VERSION}"', DOCKERFILE)


class CompilerRegistered(unittest.TestCase):
    """Mythril and forge each look for a compiler by version, and download one where
    they find none. Neither checks the download against SOLC_SHA256, and a Mythril
    that cannot download one reports an empty analysis and exits 0. The verified
    binary is copied to both places.

    forge prints nothing when it installs a compiler: on 2026-12-11 it installed one
    into /root/.svm and its log held three lines, none about it. So the proof that
    forge used the copy is that the step runs with no network, and its forge build
    succeeds there. A first version of the step looked for an `installing solc`
    line instead, and passed with forge having installed one."""

    def block(self) -> str:
        return next(b for b in run_blocks() if "/root/.solcx" in b)

    def test_the_pinned_binary_is_copied_where_mythril_and_forge_look(self):
        pins = spec.load_pins()
        block = self.block()
        for path in ("/root/.solcx/solc-v${SOLC_VERSION}",
                     "/root/.svm/${SOLC_VERSION}/solc-${SOLC_VERSION}"):
            self.assertIn(f'cp /usr/local/bin/solc "{path}"', block)
        expanded = expand(block, pins)
        self.assertIn(f'cp /usr/local/bin/solc "/root/.solcx/solc-v{pins["SOLC_VERSION"]}"', expanded)
        self.assertIn(f'cp /usr/local/bin/solc "/root/.svm/{pins["SOLC_VERSION"]}'
                      f'/solc-{pins["SOLC_VERSION"]}"', expanded)

    def test_it_fetches_nothing_and_has_no_network(self):
        block = self.block()
        self.assertTrue(block.startswith("--network=none "), "the step runs with no network")
        for word in ("curl", "pip install", "foundryup", "apt-get"):
            self.assertNotIn(word, block)

    def test_the_build_stops_unless_both_copies_name_the_pinned_version(self):
        block = self.block()
        for path in ("/root/.solcx/solc-v${SOLC_VERSION}", "/root/.svm/${SOLC_VERSION}/solc-${SOLC_VERSION}"):
            self.assertIn(f'"{path}" --version | grep "Version: ${{SOLC_VERSION}}+${{SOLC_COMMIT}}"', block)
        self.assertIn("solcx.get_installed_solc_versions()", block)
        self.assertIn("== ['${SOLC_VERSION}']", block)

    def test_forge_is_shown_to_use_the_copy_by_having_no_other_way(self):
        block = self.block()
        self.assertIn('solc_version = "%s"\\n\' "${SOLC_VERSION}" > /tmp/compiler-check/foundry.toml', block)
        self.assertIn("(cd /tmp/compiler-check && forge build --force > /tmp/compiler-check.log 2>&1)", block)
        self.assertIn('grep -q "Compiler run successful" /tmp/compiler-check.log', block)
        self.assertIn('echo "${SOLC_SHA256}  /root/.svm/${SOLC_VERSION}/solc-${SOLC_VERSION}" | sha256sum -c -', block)
        # What forge logs says nothing about whether it installed a compiler.
        self.assertNotIn("installing solc", block)

    def test_it_comes_after_the_verified_download_and_after_mythrils_venv(self):
        blocks = run_blocks()
        at = blocks.index(self.block())
        download = next(i for i, b in enumerate(blocks) if "solc-linux-amd64-v${SOLC_VERSION}" in b)
        venv = next(i for i, b in enumerate(blocks) if "python3 -m venv /opt/venv-mythril" in b)
        self.assertLess(download, at)
        self.assertLess(venv, at)

    def test_nothing_of_the_check_stays_in_the_image(self):
        self.assertTrue(self.block().rstrip().endswith("rm -rf /tmp/compiler-check /tmp/compiler-check.log"))


if __name__ == "__main__":
    unittest.main()
