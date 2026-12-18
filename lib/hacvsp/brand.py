"""The retired words and phrases, and where they still are.

`hacvsp brand` scans the files git knows in this repository, tracked and
untracked but not ignored, and prints every line that holds one. It exits 1
when there is any. A client engagement directory is ignored by git, so it is
never scanned.

Four things are left out on purpose. This file and its test name
the words because they are the check and the check's test. A
directory named `old` holds
client-era fixtures, so the import of an old suppressions file has a test.
`ca-certificates` is a package name in the two Dockerfiles. The name a client
repository gives its own suppressions file is the client's: governance imports
it once and Stage 3's runner reads it, and in those two files that name alone
is not a hit.

The em dash is retired with them. The rule book: no em dashes in anything
rendered for a client, and none in files added or edited. The sweep of 2026-12-17
removed the last 29 lines; the check keeps them out.

The rule book, AGENTS.md, is not scanned either: untracked and ignored since
2026-12-15, on the owner's word, because nothing that builds or runs reads it.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Retired names, titles and assurance words, as AGENTS.md's vocabulary lists them,
# the em dash (the rule book: none in anything rendered for a client, and none in
# files added or edited), and the project's name misspelled: hac followed by three of
# the letters s, v and p in any order but the right one. Two forms have been written. Hacsvp, in the four
# EIP-712 type names from commit 59bfa55, reaching fourteen files before the owner
# had it corrected (2026-12-14). Hacssp, twice in the docstrings of governance.py,
# found and corrected 2026-12-15. The same slips made a stray package directory once
# and wrong paths in the agent's own commands. The name is HACVSP, Hacvsp in a type
# name, hacvsp as the package and the command.
RETIRED = [
    r"proven safe",
    r"certif",
    r"high-assurance",
    r"security pipeline",
    r"principal security engineer",
    r"security_assurance",
    r"security-suppressions",
    r"security review",
    r"audited",
    r"guaranteed",
    r"\bhac(?!vsp)[svp]{3}",
    "\u2014",
]
PATTERN = re.compile("|".join(RETIRED), re.IGNORECASE)
EXEMPT_FILES = ("lib/hacvsp/brand.py", "tests/test_brand.py")
EXEMPT_DIRS = ("old",)
# ca-certificates: the "certif" of a package name, not a claim. The other line is
# the tripwire that records the incident it was born from.
EXEMPT_LINES = re.compile(r"ca-certificates|hacsvp/hacvsp", re.IGNORECASE)
# The long name is written once, as the README's title, and nowhere else: the owner,
# 2026-12-14 ("just don't use the long name everywhere, that doesn't mean remove it
# completely"). "security pipeline" stays retired in every other line of every file.
EXEMPT_TITLE = {"README.md": "# HACVSP: High Accuracy Contract Verification & Security Pipeline"}
# The name a client repository gives its own suppressions file. It cannot be renamed here:
# governance imports that file once and Stage 3's runner reads it. In those two files the
# name is taken out of a line before the retired phrases are looked for, so anything else
# retired on the same line is still a hit, and the name is still a hit in every other file.
CLIENT_SUPPRESSIONS_FILE = re.compile(r"\.security-suppressions\.json")
READS_CLIENT_SUPPRESSIONS = ("lib/hacvsp/governance.py", "stages/03-static-analysis/run.sh")


def scanned_files(root: Path = REPO_ROOT) -> list[str]:
    """Every file git lists as tracked or untracked and not ignored, by path."""
    res = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-co", "--exclude-standard", "-z"],
        capture_output=True, check=True,
    )
    return sorted({p for p in res.stdout.decode("utf-8", "replace").split("\0") if p})


def line_hits(path: str, text: str) -> list[tuple[str, int, str]]:
    """(path, line number, line) for each line of `text` that holds a retired phrase."""
    if path in EXEMPT_FILES or any(part in EXEMPT_DIRS for part in path.split("/")[:-1]):
        return []
    if "\0" in text[:8000]:  # a binary file
        return []
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        if path in EXEMPT_TITLE and number == 1 and line == EXEMPT_TITLE[path]:
            continue
        judged = CLIENT_SUPPRESSIONS_FILE.sub("", line) if path in READS_CLIENT_SUPPRESSIONS else line
        if PATTERN.search(judged) and not EXEMPT_LINES.search(line):
            found.append((path, number, line))
    return found


def scan(root: Path = REPO_ROOT) -> list[tuple[str, int, str]]:
    hits: list[tuple[str, int, str]] = []
    for path in scanned_files(root):
        try:
            text = (root / path).read_text(encoding="utf-8", errors="replace")
        except OSError:  # a vanished file, or one git lists that cannot be read
            hits.append((path, 0, "could not be read"))
            continue
        hits.extend(line_hits(path, text))
    return hits


def report(hits: list[tuple[str, int, str]], out=print) -> int:
    if hits:
        out(f"BRAND: NO_GO: {len(hits)} lines hold retired wording:")
        for path, number, line in hits:
            out(f"  {path}:{number}: {line.strip()[:160]}")
        return 1
    out("BRAND: GO: no retired wording in the files git knows")
    return 0
