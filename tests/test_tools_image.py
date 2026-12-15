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


class CompilersFromThePin(unittest.TestCase):
    """The solc pull request (D63, D65). The owner, 2026-12-14: "docker/pins.env is the one
    place that says which compilers the tools image carries. Adding or swapping one there
    realigns everything else; nothing else names a version."

    The definition names no compiler, no build and no hash. Its last four steps install the
    pin file's own table, hold Mythril's library to it, take forge-std at a pinned commit,
    and prove every tool at work with each compiler, with no network. The scripts they run
    are executed by tests/test_compiler_check.py.

    forge prints nothing when it installs a compiler: on 2026-12-11 it installed one into
    /root/.svm and its log held three lines, none about it. So the proof that forge used the
    installed copies is that the check runs with no network and succeeds there. A first
    version of the step before these looked for an `installing solc` line instead, and
    passed with forge having installed one."""

    def block(self, needle: str) -> str:
        return next(b for b in run_blocks() if needle in b)

    @staticmethod
    def code(text: str) -> str:
        """The instructions of a file, without the comments, which name what they explain."""
        return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))

    def mounts(self, block: str) -> dict:
        """What a RUN step mounts, by the path it takes from the repository."""
        return dict(re.findall(r"--mount=type=(?:bind|cache),source=(\S+),target=(\S+)", block))

    def test_the_definition_and_compose_name_no_compiler_build_or_hash_of_their_own(self):
        for word in ("ARG SOLC", "solc-linux-amd64", "SOLC_VERSION", "SOLC_COMMIT", "SOLC_SHA256"):
            with self.subTest(where="the definition", word=word):
                self.assertNotIn(word, self.code(DOCKERFILE))
        for word in ("SOLC", "solc"):
            with self.subTest(where="compose", word=word):
                self.assertNotIn(word, self.code(COMPOSE))

    def test_every_compiler_is_installed_from_the_pin_file_by_the_script(self):
        block = self.block("install_compilers.sh")
        self.assertEqual(self.mounts(block), {"docker/pins.env": "/tmp/hacvsp-pins.env",
                                              "docker/compiler-check/install_compilers.sh":
                                                  "/tmp/install_compilers.sh"})
        self.assertIn("bash /tmp/install_compilers.sh /tmp/hacvsp-pins.env", block)

    def test_the_pin_file_is_in_no_layer(self):
        """A re-pin records an image digest in docker/pins.env. Were the file copied into
        the image, every step after the copy would build again."""
        self.assertNotIn("COPY docker/pins.env", DOCKERFILE)
        self.assertNotIn("ADD docker/pins.env", DOCKERFILE)

    def test_the_compilers_are_installed_after_every_tool(self):
        blocks = run_blocks()
        at = blocks.index(self.block("install_compilers.sh"))
        for tool, marker in (("z3", "venv-z3"), ("forge", "foundryup"), ("slither", "venv-slither"),
                             ("mythril", "venv-mythril"), ("crytic-compile", "venv-crytic"),
                             ("solhint", "npm ci"), ("node", "/opt/node"), ("gambit", "gambit"),
                             ("hevm", "hevm"), ("echidna", "echidna"), ("medusa", "medusa"),
                             ("cosign", "cosign"), ("syft", "syft"), ("trivy", "trivy")):
            with self.subTest(tool=tool):
                self.assertLess(next(i for i, b in enumerate(blocks) if marker in b), at)

    def test_mythrils_library_lists_exactly_the_carried_compilers_with_no_network(self):
        block = self.block("solcx_lists.py")
        self.assertTrue(block.startswith("--network=none "), "the step runs with no network")
        self.assertEqual(self.mounts(block), {"docker/pins.env": "/tmp/hacvsp-pins.env",
                                              "docker/compiler-check/solcx_lists.py":
                                                  "/tmp/compiler-check-solcx.py"})
        self.assertIn("/opt/venv-mythril/bin/python /tmp/compiler-check-solcx.py /tmp/hacvsp-pins.env",
                      block)
        blocks = run_blocks()
        self.assertLess(blocks.index(self.block("install_compilers.sh")), blocks.index(block))

    def test_forge_std_is_taken_at_the_pinned_commit_and_the_build_stops_while_it_is_unpinned(self):
        pins = spec.load_pins()
        self.assertRegex(pins["FORGE_STD_COMMIT"], r"^[0-9a-f]{40}$")
        self.assertRegex(DOCKERFILE, r"(?m)^ARG FORGE_STD_COMMIT=UNPINNED$")
        self.assertIn("        FORGE_STD_COMMIT: ${FORGE_STD_COMMIT}\n", COMPOSE)
        clones = [b for b in run_blocks() if "github.com/foundry-rs/forge-std" in b]
        self.assertEqual(len(clones), 1, "forge-std is cloned in one step")
        clone = clones[0]
        self.assertIn('test "${FORGE_STD_COMMIT}" != "UNPINNED"', clone)
        self.assertIn('git -C /forge-std checkout -q --detach "${FORGE_STD_COMMIT}"', clone)
        self.assertIn('test "$(git -C /forge-std rev-parse HEAD)" = "${FORGE_STD_COMMIT}"', clone)
        self.assertIn("--mount=type=cache,target=/forge-std", clone)

    def test_every_tool_is_proven_against_every_compiler_with_no_network(self):
        block = self.block("prove-all.sh")
        self.assertTrue(block.startswith("--network=none "), "the step runs with no network")
        self.assertEqual(self.mounts(block), {"docker/pins.env": "/tmp/hacvsp-pins.env",
                                              "docker/compiler-check": "/compiler-check",
                                              "lib": "/hacvsp-lib"})
        self.assertIn("--mount=type=cache,target=/forge-std", block)
        self.assertIn("HACVSP_LIB=/hacvsp-lib bash /compiler-check-run/prove-all.sh /tmp/hacvsp-pins.env",
                      block)
        self.assertEqual(block, run_blocks()[-1], "nothing is installed after the proof")
        self.assertTrue(block.rstrip().endswith("rm -rf /compiler-check-run"))

    def test_nothing_of_the_last_four_steps_is_in_a_layer(self):
        """A file copied in and removed in a later step is out of the image's filesystem and
        still in its layers. These steps mount what they read."""
        copied = re.findall(r"(?m)^(?:COPY|ADD) (\S+)", DOCKERFILE)
        self.assertTrue(copied, "the definition copies its lock files in")
        for source in copied:
            with self.subTest(source=source):
                self.assertFalse(source.startswith(("docker/pins.env", "docker/compiler-check", "lib")),
                                 source)


if __name__ == "__main__":
    unittest.main()
