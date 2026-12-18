"""The CLI's command surface, and `hacvsp repin`, the re-audit step."""
import contextlib
import io
import json
import re
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import engagement as eng_mod, ledger as ledger_mod, main
from test_workcopy import GIT, commit, git

COMMANDS = {"init", "audit", "stage", "gate", "status", "doctor", "sign", "verify", "brand", "gates",
            "logs", "report", "repin", "fleet", "corpus", "acks", "findings", "register", "pending",
            "ui", "list"}

# Where an operator meets a command. A command in none of these is one nobody is told to run.
OPERATING_DOCS = ("commands", "docs", "skills", "README.md", "Makefile")


def _offered() -> set[str]:
    """The commands `hacvsp --help` offers, read from its usage line: one brace set of
    names, wherever the width makes argparse break it."""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        try:
            main.main(["--help"])
        except SystemExit as stopped:
            code = stopped.code
    assert code == 0, code
    flat = "".join(said.getvalue().split())
    return set(re.search(r"\{([a-z0-9-]+(?:,[a-z0-9-]+)*)\}", flat).group(1).split(","))


def _operating_docs_text(root: Path) -> str:
    parts = []
    for name in OPERATING_DOCS:
        p = root / name
        if p.is_file():
            parts.append(p.read_text())
        elif p.is_dir():
            parts += [f.read_text(errors="replace") for f in sorted(p.rglob("*.md"))]
    return "\n".join(parts)


class TheCommands(unittest.TestCase):
    def test_the_cli_offers_these_commands_and_no_others(self):
        """The surface, pinned: a command does not join or leave it unnoticed. Until
        2026-12-18 it also held import-legacy, the migration path from the v0.1.0 layout."""
        self.assertEqual(_offered(), COMMANDS)

    def test_every_command_is_named_where_an_operator_reads(self):
        """Until 2026-12-18 `repin` was offered and no procedure named it."""
        text = _operating_docs_text(support.ROOT)
        for cmd in sorted(COMMANDS):
            with self.subTest(command=cmd):
                self.assertRegex(text, rf"(?<![A-Za-z0-9-])(?:hacvsp|make) +{cmd}(?![A-Za-z0-9-])")

    def test_a_retired_command_is_refused_before_anything_runs(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as stopped:
            main.main(["import-legacy", "--engagement", "demo"])
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("invalid choice: 'import-legacy'", errors.getvalue())


class Repin(support.FixtureCase):
    """`hacvsp repin`: the engagement's clone moves to the new commit, `engagement.json`
    is pinned there, and a `superseded` record ends every earlier verdict. It is how an
    audit follows a fix. Until 2026-12-18 no test ran it."""

    def _engagement_at(self, first: str, remote: Path) -> support.Engagement:
        eng = support.Engagement(self.root / "engagements" / "demo")
        subprocess.run(["git", "clone", "-q", str(remote), str(eng.dir / "repo")],
                       capture_output=True, text=True, env=GIT, check=True)
        git(eng.dir / "repo", "checkout", "-q", first)
        eng.write("engagement.json", support.config(
            target={"repo": str(remote), "commit": first, "subdir": None}))
        ledger_mod.append(eng.dir, ledger_mod.build_record(
            eng.dir, 3, {"decision": "GO", "run_id": "r3", "details": {}, "failures": [],
                         "warnings": []},
            run_meta={"run_id": "r3", "target": {"commit": first}}))
        return eng

    def test_repin_moves_the_clone_and_supersedes_every_earlier_verdict(self):
        remote = self.root / "remote"
        (remote / "src").mkdir(parents=True)
        (remote / "src" / "V.sol").write_text("contract V { uint x; }\n")
        git(remote, "init", "-q", ".")
        first = commit(remote, "the first state")
        (remote / "src" / "V.sol").write_text("contract V { uint public x; }\n")
        second = commit(remote, "the fix")
        eng = self._engagement_at(first, remote)
        before = len(ledger_mod.load(eng.dir)["verdicts"])

        said = io.StringIO()
        with mock.patch.object(eng_mod, "ENGAGEMENTS", eng.dir.parent), \
                mock.patch.dict("os.environ", GIT), contextlib.redirect_stdout(said):
            main.main(["repin", "--engagement", "demo", "--commit", second])

        self.assertEqual(git(eng.dir / "repo", "rev-parse", "HEAD"), second)
        meta = json.loads((eng.dir / "engagement.json").read_text())
        self.assertEqual(meta["target"]["commit"], second)
        led = ledger_mod.load(eng.dir)
        self.assertEqual(len(led["verdicts"]), before + 1)  # history is appended to, never rewritten
        last = led["verdicts"][-1]
        self.assertEqual((last["kind"], last["previous_commit"], last["commit"]),
                         ("superseded", first, second))
        self.assertIsNone(ledger_mod.latest(led, 3))  # the GO at the old commit no longer counts
        self.assertIn("re-pinned", said.getvalue())

    def test_a_repin_to_a_commit_the_remote_does_not_have_stops_before_the_pin_moves(self):
        remote = self.root / "remote"
        (remote / "src").mkdir(parents=True)
        (remote / "src" / "V.sol").write_text("contract V { uint x; }\n")
        git(remote, "init", "-q", ".")
        first = commit(remote, "the first state")
        eng = self._engagement_at(first, remote)
        with mock.patch.object(eng_mod, "ENGAGEMENTS", eng.dir.parent), \
                mock.patch.dict("os.environ", GIT), self.assertRaises(subprocess.CalledProcessError):
            eng_mod.repin("demo", "f" * 40)
        self.assertEqual(json.loads((eng.dir / "engagement.json").read_text())["target"]["commit"],
                         first)
        self.assertEqual(git(eng.dir / "repo", "rev-parse", "HEAD"), first)
        self.assertEqual(ledger_mod.latest(ledger_mod.load(eng.dir), 3)["decision"], "GO")


if __name__ == "__main__":
    unittest.main()
