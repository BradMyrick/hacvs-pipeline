"""hacvsp brand: the retired words, and where they still are."""
import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # puts lib/ on sys.path
from hacvsp import brand, main as cli

PHRASES = ["proven safe", "certified", "High-Assurance", "security pipeline",
           "Principal Security Engineer", "SECURITY_ASSURANCE.md", ".security-suppressions.json",
           "security review", "audited", "guaranteed"]


class Retired(unittest.TestCase):
    def test_each_retired_phrase_is_a_hit_whatever_its_case(self):
        for phrase in PHRASES:
            with self.subTest(phrase=phrase):
                self.assertEqual(len(brand.line_hits("README.md", f"a line about {phrase} here\n")), 1)

    def test_the_vocabulary_of_the_rule_book_is_all_covered(self):
        """Every phrase AGENTS.md tells the agent never to write is one the check finds."""
        for never in ("security review", "audited", "fully audited", "audit-certified",
                      "certified safe", "proven safe", "certify", "certified", "guaranteed"):
            with self.subTest(phrase=never):
                self.assertEqual(len(brand.line_hits("docs/x.md", f"we {never} it\n")), 1)

    def test_a_line_without_one_is_left_alone(self):
        for clean in ("The audit ran 14 stages.\n", "The auditor signs.\n",
                      "The reviewer ratified it.\n"):
            with self.subTest(line=clean.strip()):
                self.assertEqual(brand.line_hits("docs/x.md", clean), [])

    def test_what_is_left_out_on_purpose(self):
        self.assertEqual(brand.line_hits("AGENTS.md", "audited\n"), [])
        self.assertEqual(brand.line_hits("lib/hacvsp/brand.py", "audited\n"), [])
        self.assertEqual(brand.line_hits("tests/test_brand.py", "audited\n"), [])
        self.assertEqual(brand.line_hits("tests/fixtures/old/import.md", "audited\n"), [])
        self.assertEqual(brand.line_hits("docker/hacvsp-tools.Dockerfile", "apt-get install ca-certificates\n"), [])
        self.assertEqual(brand.line_hits("docs/image.bin", "audited\0audited\n"), [])

    def test_the_report_names_each_hit_and_fails_on_any(self):
        said = io.StringIO()
        code = brand.report([("README.md", 3, "  fully audited  ")], out=said.write)
        self.assertEqual(code, 1)
        self.assertIn("BRAND: NO_GO: 1 lines hold retired wording:", said.getvalue())
        self.assertIn("README.md:3: fully audited", said.getvalue())
        said = io.StringIO()
        self.assertEqual(brand.report([], out=said.write), 0)
        self.assertIn("BRAND: GO", said.getvalue())

    def test_the_command_exits_with_what_the_report_says(self):
        with mock.patch.object(brand, "scan", return_value=[("x.md", 1, "audited")]), \
                contextlib.redirect_stdout(io.StringIO()) as said:
            with self.assertRaises(SystemExit) as caught:
                cli.cmd_brand(None)
        self.assertEqual((caught.exception.code, "x.md:1: audited" in said.getvalue()), (1, True))
        with mock.patch.object(brand, "scan", return_value=[]), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                cli.cmd_brand(None)
        self.assertEqual(caught.exception.code, 0)

    def test_it_scans_what_git_knows_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".gitignore").write_text("ignored.md\nengagements/\n")
            (root / "tracked.md").write_text("clean, and staged\n")
            (root / "new.md").write_text("this was audited\n")
            (root / "ignored.md").write_text("guaranteed\n")
            (root / "engagements").mkdir()
            (root / "engagements" / "e.md").write_text("audited, a client's file\n")
            subprocess.run(["git", "-C", str(root), "add", ".gitignore", "tracked.md"], check=True)
            self.assertEqual(brand.scanned_files(root), [".gitignore", "new.md", "tracked.md"])
            self.assertEqual(brand.scan(root), [("new.md", 1, "this was audited")])

    def test_it_runs_on_this_repository(self):
        """The count moves with the rename work. What must hold is its shape."""
        known = set(brand.scanned_files())
        hits = brand.scan()
        self.assertIn("README.md", known)
        for path, number, line in hits:
            self.assertIn(path, known)
            self.assertGreaterEqual(number, 1)


if __name__ == "__main__":
    unittest.main()
