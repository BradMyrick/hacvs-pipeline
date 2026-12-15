"""docker/kontrol.Dockerfile, read as text, and what it is fed.

The solc pull request (D63, D65). The owner, 2026-12-14: "docker/pins.env is the one place
that says which compilers the tools image carries. Adding or swapping one there realigns
everything else; nothing else names a version."

Stage 12 ran with a network while this image held no compiler for its forge (1.5.1), which
looks in /home/user/.svm/<v>/ and, finding none there, fetched the release list and the
compiler at run time. The image now installs every compiler the pin lists where that forge
looks, and its build proves forge, kontrol build and kontrol prove at work with each of
them, with no network, as the account the stage runs as. The build itself is the proof that
these words hold. Here is what make test can check without Docker; the scripts the steps
run are executed by tests/test_compiler_check.py.
"""
import re
import unittest
from pathlib import Path

import support  # puts lib/ on sys.path
from hacvsp import spec
from test_tools_image import code, mounts, run_blocks

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "docker" / "kontrol.Dockerfile").read_text()
COMPOSE = (ROOT / "docker" / "compose.yaml").read_text()


class TheCompilers(unittest.TestCase):
    def block(self, needle: str) -> str:
        return next(b for b in run_blocks(DOCKERFILE) if needle in b)

    def test_every_compiler_comes_from_the_pin_file_through_the_tools_image_s_installer(self):
        for word in ("ARG SOLC", "solc-linux-amd64", "SOLC_VERSION", "SOLC_SHA256"):
            with self.subTest(word=word):
                self.assertNotIn(word, code(DOCKERFILE))
        self.assertNotIn("COPY docker/pins.env", DOCKERFILE)
        block = self.block("install_compilers.sh")
        self.assertEqual(mounts(block), {"docker/pins.env": "/tmp/hacvsp-pins.env",
                                         "docker/compiler-check/install_compilers.sh":
                                             "/tmp/install_compilers.sh"})
        self.assertIn("bash /tmp/install_compilers.sh /tmp/hacvsp-pins.env /tmp/stage", block)

    def test_the_copies_go_where_this_image_s_forge_looks_owned_by_the_stage_s_account(self):
        block = self.block("install_compilers.sh")
        for line in ("install -d -m 0755 -o 1010 -g 1010 /home/user/.svm",
                     "cp -r /tmp/stage/root/.svm/. /home/user/.svm/",
                     "chown -R 1010:1010 /home/user/.svm",
                     "install -m 0755 /tmp/stage/usr/local/bin/solc /usr/local/bin/solc",
                     "rm -rf /tmp/stage"):
            with self.subTest(line=line):
                self.assertIn(line, block)
        self.assertNotIn(".solcx", block, "Mythril is not in this image")

    def test_forge_std_is_taken_at_the_pinned_commit_and_compose_passes_it(self):
        pins = spec.load_pins()
        self.assertRegex(pins["FORGE_STD_COMMIT"], r"^[0-9a-f]{40}$")
        self.assertRegex(DOCKERFILE, r"(?m)^ARG FORGE_STD_COMMIT=UNPINNED$")
        self.assertEqual(COMPOSE.count("        FORGE_STD_COMMIT: ${FORGE_STD_COMMIT}\n"), 2,
                         "the tools build and the Kontrol build each take it")
        clones = [b for b in run_blocks(DOCKERFILE) if "github.com/foundry-rs/forge-std" in b]
        self.assertEqual(len(clones), 1)
        clone = clones[0]
        self.assertIn('test "${FORGE_STD_COMMIT}" != "UNPINNED"', clone)
        self.assertIn('test "$(git -C /forge-std rev-parse HEAD)" = "${FORGE_STD_COMMIT}"', clone)
        self.assertIn("--mount=type=cache,target=/forge-std", clone)

    def test_the_proof_runs_as_the_stage_s_account_with_no_network(self):
        block = self.block("prove-kontrol.sh")
        self.assertTrue(block.startswith("--network=none "), "the step runs with no network")
        self.assertEqual(mounts(block), {"docker/pins.env": "/tmp/hacvsp-pins.env",
                                         "docker/compiler-check": "/compiler-check",
                                         "lib": "/hacvsp-lib"})
        self.assertIn("--mount=type=cache,target=/forge-std", block)
        self.assertIn("HACVSP_LIB=/hacvsp-lib bash /compiler-check/prove-all.sh /tmp/hacvsp-pins.env "
                      "prove-kontrol.sh", block)
        before = DOCKERFILE[:DOCKERFILE.index("prove-all.sh")]
        self.assertEqual(re.findall(r"(?m)^USER (\S+)$", before)[-1], "user",
                         "kontrol works only as the base image's own account")
        self.assertEqual(re.findall(r"(?m)^ENV HOME=(\S+)$", before)[-1], "/home/user",
                         "forge looks for a compiler under HOME")

    def test_nothing_of_the_new_steps_is_in_a_layer(self):
        self.assertEqual(re.findall(r"(?m)^(?:COPY|ADD) (\S+)", DOCKERFILE), [])


if __name__ == "__main__":
    unittest.main()
