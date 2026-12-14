"""lib/hacvsp/workcopy.py: the disposable copy of the client's checkout that a stage
runs in, on real git repositories. Each test pins something captured on 2026-12-14
(git 2.43.0): `git checkout-index` reads only and keeps files `.gitattributes` marks
`export-ignore`, which `git archive` drops; a submodule is copied from its own
directory; `git status` is made to leave the index alone; and the plain status
cannot see a build that wrote into an ignored directory."""
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import evidence as ev, workcopy

GIT = {**os.environ,
       "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
       "GIT_CONFIG_COUNT": "4",
       "GIT_CONFIG_KEY_0": "user.email", "GIT_CONFIG_VALUE_0": "fixture@example.invalid",
       "GIT_CONFIG_KEY_1": "user.name", "GIT_CONFIG_VALUE_1": "fixture",
       "GIT_CONFIG_KEY_2": "protocol.file.allow", "GIT_CONFIG_VALUE_2": "always",
       "GIT_CONFIG_KEY_3": "init.defaultBranch", "GIT_CONFIG_VALUE_3": "main"}


def git(where: Path, *args: str) -> str:
    res = subprocess.run(["git", "-C", str(where), *args], capture_output=True, text=True, env=GIT)
    if res.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} in {where}: {res.stderr}")
    return res.stdout.strip()


def commit(where: Path, message: str) -> str:
    git(where, "add", "-A")
    git(where, "commit", "-q", "-m", message)
    return git(where, "rev-parse", "HEAD")


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def library(root: Path) -> Path:
    """A repository used as a submodule, with a submodule of its own."""
    inner = root / "inner-src"
    inner.mkdir(parents=True)
    git(inner, "init", "-q")
    write(inner / "Deep.sol", "contract Deep {}\n")
    commit(inner, "inner")
    lib = root / "lib-src"
    lib.mkdir(parents=True)
    git(lib, "init", "-q")
    write(lib / "Lib.sol", "library Lib {}\n")
    git(lib, "submodule", "add", "-q", str(inner), "vendor/inner")
    commit(lib, "vendor the inner library")
    return lib


def project(root: Path) -> Path:
    """A client repository: sources, a submodule, a script, a symlink, a file that
    .gitattributes hides from git archive, and build output that is ignored."""
    lib = library(root)
    repo = root / "client"
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    write(repo / "src" / "Vault.sol", "contract Vault {}\n")
    write(repo / "sub" / "inner.txt", "inner\n")
    write(repo / ".gitattributes", "secret-for-export.txt export-ignore\n")
    write(repo / "secret-for-export.txt", "kept by a checkout, dropped by git archive\n")
    write(repo / ".gitignore", "out/\ncache/\n")
    write(repo / "foundry.toml", '[profile.default]\nsrc = "src"\nsolc_version = "0.8.38"\n')
    script = repo / "scripts" / "run.sh"
    write(script, "#!/bin/sh\necho hi\n")
    script.chmod(0o755)
    (repo / "link.sol").symlink_to(os.path.join("src", "Vault.sol"))
    git(repo, "submodule", "add", "-q", str(lib), "lib/vendor")
    commit(repo, "the client's sources")
    return repo


def monorepo(root: Path) -> Path:
    """A client repository whose project is one directory of it. The root holds a
    file that .gitattributes hides from git archive."""
    lib = library(root)
    repo = root / "client"
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    write(repo / "README.md", "# the repository\n")
    write(repo / ".gitattributes", "root-only.txt export-ignore\n")
    write(repo / "root-only.txt", "at the root\n")
    write(repo / "apps" / "README.md", "another project\n")
    proj = repo / "packages" / "protocol"
    write(proj / "src" / "Vault.sol", "contract Vault {}\n")
    write(proj / "foundry.toml", '[profile.default]\nsrc = "src"\nsolc_version = "0.8.38"\n')
    script = proj / "scripts" / "run.sh"
    write(script, "#!/bin/sh\necho hi\n")
    script.chmod(0o755)
    (proj / "link.sol").symlink_to(os.path.join("src", "Vault.sol"))
    git(repo, "submodule", "add", "-q", str(lib), "packages/protocol/lib/vendor")
    commit(repo, "the client's sources")
    return repo


def engagement(root: Path, name: str, source: str = "client", subdir: str | None = None,
               recurse: bool = True) -> support.Engagement:
    """An engagement as `hacvsp audit` makes one: target/ is a symlink into a clone,
    to the clone itself or, as with `--subdir`, to one directory of it."""
    eng = support.Engagement(root / name)
    (eng.dir / "target").rmdir()
    subprocess.run(["git", "clone", "-q", *(["--recurse-submodules"] if recurse else []),
                    str(root / source), str(eng.dir / "repo")],
                   capture_output=True, text=True, env=GIT, check=True)
    (eng.dir / "target").symlink_to(os.path.join("repo", subdir) if subdir else "repo",
                                    target_is_directory=True)
    return eng


def blobs(where: Path, at: str) -> int:
    """Files and symlinks a commit holds below `where`, not counting its submodules."""
    return sum(1 for line in git(where, "ls-tree", "-r", at).splitlines()
               if line.split(" ", 1)[0] in ("100644", "100755", "120000"))


class TheCopy(support.FixtureCase):
    def setUp(self):
        super().setUp()
        self.project = project(self.root)
        self.eng = engagement(self.root, "demo")
        self.head = git(self.eng.dir / "repo", "rev-parse", "HEAD")

    def copy(self) -> dict:
        self.run_id = ev.new_run_id(4)
        return workcopy.materialize(self.eng.dir, self.run_id, self.head)

    def listing(self, where: Path) -> list[str]:
        return sorted(p.relative_to(where).as_posix() for p in where.rglob("*")
                      if p.is_symlink() or p.is_file())

    def tracked(self, where: Path, at: str) -> int:
        return sum(1 for line in git(where, "ls-tree", "-r", at).splitlines()
                   if line.split(" ", 1)[0] in ("100644", "100755", "120000"))

    def test_the_copy_is_what_a_checkout_of_the_commit_holds(self):
        found = self.copy()
        work = self.eng.dir / "work" / self.run_id
        repo = self.eng.dir / "repo"
        expected = self.tracked(repo, self.head) + self.tracked(repo / "lib/vendor", git(repo / "lib/vendor", "rev-parse", "HEAD")) \
            + self.tracked(repo / "lib/vendor/vendor/inner", git(repo / "lib/vendor/vendor/inner", "rev-parse", "HEAD"))
        self.assertEqual(found["files"], expected)
        # Files .gitattributes hides from git archive are there: a checkout has them.
        self.assertTrue((work / "secret-for-export.txt").is_file())
        self.assertEqual((work / "scripts/run.sh").stat().st_mode & 0o111, 0o111)
        self.assertTrue((work / "link.sol").is_symlink())
        self.assertEqual((work / "lib/vendor/Lib.sol").read_text(), "library Lib {}\n")
        self.assertTrue((work / "lib/vendor/vendor/inner/Deep.sol").is_file())
        # Nothing in the copy is a repository.
        self.assertEqual([p for p in work.rglob(".git")], [])
        self.assertEqual(found["path"], f"work/{self.run_id}")
        self.assertEqual(found["run_id"], self.run_id)
        self.assertEqual(found["commit"], self.head)
        self.assertEqual(found["method"], ev.WORK_METHOD)
        self.assertEqual(found["target_dir"], "")
        self.assertEqual(found["foundry_toml"], ev.digest_of(repo / "foundry.toml"))
        self.assertEqual([(s["path"], s["copied"]) for s in found["submodules"]],
                         [("lib/vendor", True), ("lib/vendor/vendor/inner", True)])
        self.assertEqual(json.loads((work / workcopy.MARKER).read_text()), found)

    def test_the_checkout_is_not_written(self):
        repo = self.eng.dir / "repo"
        index = repo / ".git" / "index"
        before = (index.stat().st_mtime_ns, index.stat().st_size, self.listing(repo / ".git"))
        self.copy()
        after = (index.stat().st_mtime_ns, index.stat().st_size, self.listing(repo / ".git"))
        self.assertEqual(before, after)
        self.assertEqual(sorted(p.name for p in (self.eng.dir / "work").iterdir()), [self.run_id])

    def test_a_copy_is_made_once_per_run_and_never_overwritten(self):
        first = self.copy()
        work = self.eng.dir / "work" / self.run_id
        (work / "src" / "Vault.sol").write_text("changed by a tool\n")
        with self.assertRaisesRegex(ev.EvidenceError, "exists already"):
            workcopy.materialize(self.eng.dir, self.run_id, self.head)
        self.assertEqual((work / "src" / "Vault.sol").read_text(), "changed by a tool\n")
        self.assertEqual(workcopy.check_for_run(work, self.run_id), first)

    def test_a_dirty_checkout_is_refused_before_anything_is_copied(self):
        repo = self.eng.dir / "repo"
        (repo / "src" / "Vault.sol").write_text("contract Vault { function f() external {} }\n")
        run_id = ev.new_run_id(4)
        with self.assertRaisesRegex(ev.EvidenceError, "the client checkout is not clean"):
            workcopy.materialize(self.eng.dir, run_id, self.head)
        self.assertFalse((self.eng.dir / "work").exists())

    def test_a_checkout_at_another_commit_than_the_run_is_refused(self):
        with self.assertRaisesRegex(ev.EvidenceError, "the client checkout is at"):
            workcopy.materialize(self.eng.dir, ev.new_run_id(4), "d" * 40)
        self.assertFalse((self.eng.dir / "work").exists())

    def test_a_submodule_that_is_not_initialized_is_named_and_not_copied(self):
        eng = engagement(self.root, "bare", recurse=False)
        head = git(eng.dir / "repo", "rev-parse", "HEAD")
        run_id = ev.new_run_id(4)
        found = workcopy.materialize(eng.dir, run_id, head)
        self.assertEqual(found["submodules"], [{"path": "lib/vendor", "copied": False,
                                                "commit": found["submodules"][0]["commit"],
                                                "state": "not initialized"}])
        self.assertEqual(self.listing(eng.dir / "work" / run_id / "lib/vendor"), [])
        self.assertEqual(found["files"], self.tracked(eng.dir / "repo", head))

    def test_a_submodule_at_another_commit_is_copied_from_nothing_and_named(self):
        """A submodule checked out at another commit is not copied, and the run's
        record says so. The copy then lacks it, and a build fails on that."""
        repo = self.eng.dir / "repo"
        lib, inner = repo / "lib/vendor", repo / "lib/vendor/vendor/inner"
        write(inner / "Later.sol", "contract Later {}\n")
        other = commit(inner, "a commit the client did not pin")
        self.assertEqual(git(lib, "submodule", "status")[:1], "+")
        record: list = []
        dest = self.root / "fill-only"
        files = workcopy._fill(lib, dest, git(lib, "rev-parse", "HEAD"), record, prefix="lib/vendor/")
        self.assertEqual(files, self.tracked(lib, "HEAD"))
        self.assertEqual(record, [{"path": "lib/vendor/vendor/inner", "copied": False,
                                   "commit": other, "state": "at another commit"}])
        # git leaves an empty directory where the submodule is; nothing of it is copied.
        self.assertEqual(self.listing(dest / "vendor/inner"), [])

    def test_a_copy_that_cannot_be_completed_is_kept_under_another_name(self):
        run_id = ev.new_run_id(4)
        with mock.patch.object(workcopy, "_copy_index", side_effect=ev.EvidenceError("disk full")):
            with self.assertRaisesRegex(ev.EvidenceError, "could not be copied.*disk full"):
                workcopy.materialize(self.eng.dir, run_id, self.head)
        kept = [p.name for p in (self.eng.dir / "work").iterdir()]
        self.assertEqual(len(kept), 1)
        self.assertTrue(kept[0].startswith(f"{run_id}.incomplete-"), kept)
        # The run id is free again: nothing holds its name.
        found = workcopy.materialize(self.eng.dir, run_id, self.head)
        self.assertEqual(found["files"] > 0, True)

    def test_the_marker_is_checked_against_the_run(self):
        found = self.copy()
        work = self.eng.dir / "work" / self.run_id
        self.assertEqual(workcopy.check_for_run(work, self.run_id), found)
        with self.assertRaisesRegex(ev.EvidenceError, f"was made for run '{self.run_id}', and this is other"):
            workcopy.check_for_run(work, "other")
        (work / workcopy.MARKER).unlink()
        with self.assertRaisesRegex(ev.EvidenceError, "is missing"):
            workcopy.check_for_run(work, self.run_id)
        (work / workcopy.MARKER).write_text("{not json")
        with self.assertRaisesRegex(ev.EvidenceError, "is not JSON"):
            workcopy.check_for_run(work, self.run_id)


class ADirectoryOfTheRepository(support.FixtureCase):
    """An engagement made with `hacvsp audit --subdir`: target/ names one directory
    of the clone, and that directory is what the runners had as /target."""

    def setUp(self):
        super().setUp()
        self.project = monorepo(self.root)
        self.eng = engagement(self.root, "monorepo", subdir="packages/protocol")
        self.repo = self.eng.dir / "repo"
        self.head = git(self.repo, "rev-parse", "HEAD")
        self.target = self.repo / "packages" / "protocol"

    def listing(self, where: Path) -> list[str]:
        return sorted(p.relative_to(where).as_posix() for p in where.rglob("*")
                      if p.is_symlink() or p.is_file())

    def test_the_copy_holds_that_directory_where_it_sits_in_the_repository(self):
        run_id = ev.new_run_id(4)
        found = workcopy.materialize(self.eng.dir, run_id, self.head)
        work = self.eng.dir / "work" / run_id
        project = work / "packages" / "protocol"
        self.assertEqual(found["target_dir"], "packages/protocol")
        self.assertEqual(self.listing(work), sorted([
            "packages/protocol/.hacvsp-work.json",
            "packages/protocol/foundry.toml", "packages/protocol/link.sol",
            "packages/protocol/scripts/run.sh", "packages/protocol/src/Vault.sol",
            "packages/protocol/lib/vendor/.gitmodules",
            "packages/protocol/lib/vendor/Lib.sol",
            "packages/protocol/lib/vendor/vendor/inner/Deep.sol",
        ]))
        vendor = self.target / "lib" / "vendor"
        inner = vendor / "vendor" / "inner"
        self.assertEqual(found["files"], blobs(self.target, self.head)
                         + blobs(vendor, git(vendor, "rev-parse", "HEAD"))
                         + blobs(inner, git(inner, "rev-parse", "HEAD")))
        self.assertEqual([(s["path"], s["copied"]) for s in found["submodules"]],
                         [("lib/vendor", True), ("lib/vendor/vendor/inner", True)])
        # Nothing of the rest of the repository is in the copy.
        self.assertEqual([p.name for p in work.iterdir()], ["packages"])
        self.assertEqual([p.name for p in (work / "packages").iterdir()], ["protocol"])
        self.assertEqual(json.loads((project / workcopy.MARKER).read_text()), found)
        self.assertEqual(workcopy.check_for_run(project, run_id), found)
        self.assertEqual(found["foundry_toml"], ev.digest_of(self.target / "foundry.toml"))
        self.assertEqual(found["path"], f"work/{run_id}")

    def test_the_checkout_is_not_written(self):
        index = self.repo / ".git" / "index"
        before = (index.stat().st_mtime_ns, index.stat().st_size)
        workcopy.materialize(self.eng.dir, ev.new_run_id(4), self.head)
        self.assertEqual((index.stat().st_mtime_ns, index.stat().st_size), before)
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")

    def test_a_build_in_the_directory_is_a_change_git_names_from_the_repository_root(self):
        """Captured 2026-12-14: from a directory below the root, `git status` prints
        the path from the root."""
        before = ev.target_state(self.eng.dir)
        (self.target / "out").mkdir()
        (self.target / "out" / "Vault.json").write_text("{}")
        after = ev.target_state(self.eng.dir)
        self.assertFalse(after["clean"])
        self.assertEqual(ev.checkout_changes(before, after), [
            "git status is not empty after the run",
            "the paths git lists as untracked or ignored differ after the run: ?? packages/protocol/out/"])


class TheCheckoutAsGitSeesIt(support.FixtureCase):
    """evidence.target_state and evidence.checkout_changes."""

    def setUp(self):
        super().setUp()
        project(self.root)
        self.eng = engagement(self.root, "demo")
        self.repo = self.eng.dir / "repo"

    def test_the_state_names_head_cleanliness_and_what_git_ignores(self):
        build = self.repo / "out"
        build.mkdir()
        (build / "Vault.json").write_text("{}")
        state = ev.target_state(self.eng.dir)
        self.assertEqual(state["commit"], git(self.repo, "rev-parse", "HEAD"))
        self.assertTrue(state["clean"])
        self.assertIn("!! out/", state["ignored"])
        self.assertNotIn("cache/", state["ignored"])

    def test_reading_the_state_leaves_the_index_alone(self):
        """`git status` rewrites the index when a file's time changed and its
        content did not. The checkout is read only, so it is told not to."""
        index = self.repo / ".git" / "index"
        before = index.stat().st_mtime_ns
        os.utime(self.repo / "src" / "Vault.sol", (1, 1))
        state = ev.target_state(self.eng.dir)
        self.assertEqual(index.stat().st_mtime_ns, before)
        self.assertTrue(state["clean"])

    def test_a_build_that_wrote_only_ignored_files_is_a_change(self):
        """The first real repository ignored out/ and cache/, so the plain status
        showed nothing after Stage 3 wrote both."""
        before = ev.target_state(self.eng.dir)
        (self.repo / "out").mkdir()
        (self.repo / "out" / "Vault.json").write_text("{}")
        after = ev.target_state(self.eng.dir)
        self.assertTrue(after["clean"])
        self.assertEqual(ev.checkout_changes(before, after), [
            "the paths git lists as untracked or ignored differ after the run: !! out/"])

    def test_what_counts_as_a_change(self):
        before = ev.target_state(self.eng.dir)
        self.assertEqual(ev.checkout_changes(before, before), [])
        self.assertEqual(ev.checkout_changes(None, before, ignored_before=ev.ignored_digest(before["ignored"])), [])
        self.assertEqual(ev.checkout_changes(None, before, ignored_before="0" * 64), [
            "the paths git lists as untracked or ignored differ after the run"])
        self.assertEqual(ev.checkout_changes(before, None), ["git cannot say what the checkout holds after the run"])
        self.assertEqual(ev.checkout_changes(before, dict(before, clean=False)), ["git status is not empty after the run"])
        self.assertEqual(ev.checkout_changes(before, dict(before, commit="d" * 40)), [
            "HEAD is " + "d" * 40 + " after the run, and was " + before["commit"]])
        self.assertEqual(ev.checkout_changes(before, {"commit": before["commit"], "clean": True}), [])
        self.assertEqual(ev.checkout_changes({"commit": "d" * 40, "clean": True},
                                            {"commit": "d" * 40, "clean": False}), ["git status is not empty after the run"])

    def test_an_engagement_that_is_not_a_git_checkout_cannot_be_read(self):
        bare = support.Engagement(self.root / "bare")
        with self.assertRaisesRegex(ev.EvidenceError, "git rev-parse HEAD failed in target"):
            ev.target_state(bare.dir)


if __name__ == "__main__":
    unittest.main()
