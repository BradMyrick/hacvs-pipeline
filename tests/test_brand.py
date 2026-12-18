"""hacvsp brand: the retired words, and where they still are."""
import contextlib
import io
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support  # puts lib/ on sys.path
from hacvsp import brand, main as cli

PHRASES = ["proven safe", "certified", "High-Assurance", "security pipeline",
           "Principal Security Engineer", "SECURITY_ASSURANCE.md", ".security-suppressions.json",
           "security review", "audited", "guaranteed", "\u2014"]


class Retired(unittest.TestCase):
    def test_each_retired_phrase_is_a_hit_whatever_its_case(self):
        for phrase in PHRASES:
            with self.subTest(phrase=phrase):
                self.assertEqual(len(brand.line_hits("README.md", f"a line about {phrase} here\n")), 1)

    def test_the_vocabulary_of_the_rule_book_is_all_covered(self):
        """Every phrase AGENTS.md tells the agent never to write is one the check finds."""
        for never in ("security review", "audited", "fully audited", "audit-certified",
                      "certified safe", "proven safe", "certify", "certified", "guaranteed",
                      "\u2014"):
            with self.subTest(phrase=never):
                self.assertEqual(len(brand.line_hits("docs/x.md", f"we {never} it\n")), 1)

    def test_a_line_without_one_is_left_alone(self):
        for clean in ("The audit ran 14 stages.\n", "The auditor signs.\n",
                      "The reviewer ratified it.\n", "Stages 13-14 ran.\n", "Stages 13\u201314 ran.\n"):
            with self.subTest(line=clean.strip()):
                self.assertEqual(brand.line_hits("docs/x.md", clean), [])

    def test_what_is_left_out_on_purpose(self):
        self.assertEqual(brand.line_hits("lib/hacvsp/brand.py", "audited\n"), [])
        self.assertEqual(brand.line_hits("tests/test_brand.py", "audited\n"), [])
        self.assertEqual(brand.line_hits("tests/fixtures/old/import.md", "audited\n"), [])
        self.assertEqual(brand.line_hits("docker/hacvsp-tools.Dockerfile", "apt-get install ca-certificates\n"), [])
        self.assertEqual(brand.line_hits("docs/image.bin", "audited\0audited\n"), [])

    def test_the_owners_two_files_are_not_published(self):
        """The owner, 2026-12-15: "the AGENTS.md is your file and shouldn't be needed to build
        or run so it should be added to the gitignore", and the full description of the
        pipeline is to be gitignored too. Neither may be a file git knows."""
        known = set(brand.scanned_files())
        self.assertNotIn("AGENTS.md", known)
        self.assertNotIn("HACVSP.md", known)

    def test_the_clients_own_suppressions_file_is_named_only_where_it_is_read(self):
        """The owner, 2026-12-14: "clear them all in one commit". A client's file name cannot
        be renamed here. In the two files that read it that name alone is not a hit; anything
        else retired on the same line still is; and the name is a hit in every other file."""
        named = 'LEGACY_SUPPRESSIONS = "target/.security-suppressions.json"\n'
        self.assertEqual(set(brand.READS_CLIENT_SUPPRESSIONS),
                         {"lib/hacvsp/governance.py", "stages/03-static-analysis/run.sh"})
        for path in brand.READS_CLIENT_SUPPRESSIONS:
            with self.subTest(path=path):
                self.assertTrue((brand.REPO_ROOT / path).is_file(), path)
                self.assertEqual(brand.line_hits(path, named), [])
                self.assertEqual(len(brand.line_hits(path, named.rstrip() + "  # fully audited\n")), 1)
                self.assertEqual(len(brand.line_hits(path, "# the security-suppressions file\n")), 1)
        for path in ("docs/x.md", "README.md", "lib/hacvsp/other.py",
                     "stages/03-static-analysis/RUNBOOK.md", "stages/03-static-analysis/gate.py"):
            with self.subTest(path=path):
                self.assertEqual(len(brand.line_hits(path, named)), 1)

    def test_the_repository_holds_no_retired_wording(self):
        """The owner, 2026-12-14: "clear them all in one commit". `make brand` passes."""
        self.assertEqual(brand.scan(), [])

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


class TheNameOfTheProject(unittest.TestCase):
    """The owner, 2026-12-14: "the types and all references to this project should be
    HACVSP. not hacsvp. ... where did this hacsvp error come from, it needs to be
    corrected everywhere". Two letters transposed entered with commit 59bfa55, in the
    four EIP-712 type names, and reached fourteen files. The same slip had made a
    stray package directory before (tools/ui-dashboard/test_pkg_guard.py records it).
    A second form, Hacssp, was found twice in governance.py's docstrings on 2026-12-15,
    and the same hand wrote wrong paths in its own commands that day. So brand fails
    on the family: hac and then three of s, v and p in any order but the right one."""

    MISSPELLED = re.compile(r"\bhac(?!vsp)[svp]{3}", re.IGNORECASE)

    def test_a_misspelled_name_is_a_hit_in_either_case_and_the_right_one_is_not(self):
        for text in ("contract HacsvpRatification", "hacsvp ui", "the HACSVP pipeline",
                     "contract HacsspRatification", "a hacvps directory", "HACSPV"):
            with self.subTest(text=text):
                self.assertEqual(len(brand.line_hits("x.md", text)), 1, text)
        for text in ("HacvspRatification", "HACVSP is a 14-stage gated audit pipeline", "hacvsp stage 1",
                     "the package lib/hacvsp and the command hacvsp"):
            with self.subTest(text=text):
                self.assertEqual(brand.line_hits("x.md", text), [], text)

    def test_the_one_line_that_records_the_incident_may_name_it(self):
        text = "Born from a real incident: a transposed package name (hacsvp/hacvsp) created a"
        self.assertEqual(brand.line_hits("tools/ui-dashboard/test_pkg_guard.py", text), [])

    def test_the_repository_holds_no_misspelled_name(self):
        """Reads the files itself, so it does not depend on brand's own list: on the code
        before 2026-12-15 brand could not see Hacssp, and this test can."""
        for path in brand.scanned_files():
            if path in brand.EXEMPT_FILES:
                continue
            text = (brand.REPO_ROOT / path).read_text(encoding="utf-8", errors="replace")
            for number, line in enumerate(text.splitlines(), start=1):
                if brand.EXEMPT_LINES.search(line):
                    continue
                self.assertIsNone(self.MISSPELLED.search(line), f"{path}:{number}: {line.strip()}")


class TheLongName(unittest.TestCase):
    """The owner, 2026-12-14: the README's title is "HACVSP High Accuracy Contract
    Verification & Security Pipeline"; then "I didn't make that rule so remove it" (the
    rule that retired the long name everywhere), and "just don't use the long name
    everywhere, that doesn't mean remove it completely". So it is written once, as the
    README's title, and "security pipeline" stays retired in every other line."""

    TITLE = "# HACVSP: High Accuracy Contract Verification & Security Pipeline"

    def test_the_readme_s_title_is_the_long_name_and_it_is_its_first_line(self):
        lines = (brand.REPO_ROOT / "README.md").read_text().splitlines()
        self.assertEqual(lines[0], self.TITLE)
        self.assertEqual(brand.EXEMPT_TITLE, {"README.md": self.TITLE})

    def test_the_title_line_is_left_alone_in_the_readme_and_nowhere_else(self):
        self.assertEqual(brand.line_hits("README.md", self.TITLE + "\n"), [])
        self.assertEqual(len(brand.line_hits("docs/x.md", self.TITLE + "\n")), 1)
        self.assertEqual(len(brand.line_hits("README.md", self.TITLE + "\n" + self.TITLE + "\n")), 1)

    def test_the_long_name_in_the_body_is_still_retired(self):
        for text in ("The High Accuracy Contract Verification & Security Pipeline runs 14 stages.\n",
                     "HACVSP (High Accuracy Contract Verification & Security Pipeline)\n"):
            with self.subTest(text=text.strip()):
                self.assertEqual(len(brand.line_hits("README.md", text)), 1)

    def test_the_readme_spells_it_out_once(self):
        readme = (brand.REPO_ROOT / "README.md").read_text()
        self.assertEqual(readme.count("Security Pipeline"), 1)

    def test_the_readme_is_a_readme(self):
        """The owner, 2026-12-15: the README "seems like its trying to be a AGENT file more
        than an actual README". The commands, pins and thresholds live in HACVSP.md, which
        git ignores. A fenced block in the README is the first step back."""
        readme = (brand.REPO_ROOT / "README.md").read_text()
        self.assertNotIn("```", readme)
        self.assertIn("kodr.pro", readme)


if __name__ == "__main__":
    unittest.main()
