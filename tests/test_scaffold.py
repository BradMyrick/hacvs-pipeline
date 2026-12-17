"""`hacvsp init`: the scaffold's compiler comes from the pin, not from the template's text.

The solc pull request (D63, D65). The owner, 2026-12-14: "docker/pins.env is the one place
that says which compilers the tools image carries. Adding or swapping one there realigns
everything else; nothing else names a version."
"""
import argparse
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # puts lib/ on sys.path
from hacvsp import main as cli, spec


class TheScaffoldCompiler(unittest.TestCase):
    def init(self, dest: Path) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            cli.cmd_init(argparse.Namespace(dir=str(dest), name=None))

    def test_a_scaffold_is_written_with_the_pin_s_default_and_the_carried_range(self):
        default, span = cli.scaffold_compiler()
        self.assertEqual(default, spec.load_pins()["SOLC_VERSION"])
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "scaffold"
            self.init(dest)
            self.assertIn(f'solc_version = "{default}"', (dest / "foundry.toml").read_text())
            files = sorted(dest.rglob("*.sol"))
            self.assertTrue(files)
            for path in files:
                with self.subTest(path=path.name):
                    self.assertIn(f"pragma solidity {span};", path.read_text())

    def test_a_second_carried_compiler_widens_the_range_and_leaves_the_default(self):
        pins = dict(spec.load_pins())
        first = pins["SOLC_VERSION"]
        table = {**pins, "SOLC_VERSIONS": f"{first} 0.9.0", "SOLC_0_9_0_COMMIT": "commit.11111111",
                 "SOLC_0_9_0_SHA256": "1" * 64}
        with mock.patch.object(spec, "load_pins", return_value=table):
            self.assertEqual(cli.scaffold_compiler(), (first, f">={first} <0.10.0"))

    def test_the_template_says_what_the_pin_says(self):
        """The template's text is what a scaffold starts from. If it named another compiler
        than the pin, a scaffold copied by hand would differ from one `hacvsp init` made."""
        default, span = cli.scaffold_compiler()
        template = spec.REPO_ROOT / "templates" / "workstation"
        self.assertIn(f'solc_version = "{default}"', (template / "foundry.toml").read_text())
        files = sorted(template.rglob("*.sol"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(path=path.name):
                self.assertIn(f"pragma solidity {span};", path.read_text())


if __name__ == "__main__":
    unittest.main()
