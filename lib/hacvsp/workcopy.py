"""The disposable copy of the client's checkout that a stage runs in (plan 5.6).

The client's checkout is read-only. Before a stage runs, the CLI copies the pinned
commit into `engagements/<slug>/work/<run_id>/`. The runner gets that directory
read-write as `/work`, and the checkout read-only as `/target`. Whatever a tool
writes there, `forge clean` included, lands in the copy and never in the checkout.

How the copy is made, and why (captures of 2026-12-14, git 2.43.0 on the host and
2.39.5 in the tools image):

  * `git checkout-index --all --prefix=<dir>/` writes every file of the index. With
    `git status --porcelain` empty and HEAD at the pin, the index is the pinned
    commit. It reads only: the time and size of the index do not change. It writes
    what a checkout holds, including files that `.gitattributes` marks
    `export-ignore`, which `git archive` leaves out.
  * It writes no `.git`, so nothing in the copy is a repository.
  * A submodule is a commit to git and not files, so the first copy leaves its
    directory empty. Each submodule that `git submodule status` shows at its
    recorded commit is copied the same way from its own directory, and so on for
    its own submodules. One that is not initialized, or at another commit, is
    recorded and not copied: the copy then lacks it, and the stage fails on that.
  * `git worktree add` was not used. It registers the copy in the client clone's
    `.git/worktrees/`, which is a write into the checkout.
  * An engagement made with `hacvsp audit --subdir` has `target/` naming a
    directory below the clone's root, and that directory is what the runners saw
    as `/target`. From such a directory, `checkout-index --all` writes the files
    under it at their path from the repository root (`<copy>/packages/protocol/`),
    `ls-tree` and `submodule status` name them from the directory itself
    (`lib/vendor`), and `submodule status` lists the submodules under it only.
    So the copy holds that directory where it sits in the repository, the
    record's `target_dir` names it, and the CLI mounts it as `/work`.

A copy carries a marker, `.hacvsp-work.json`, with the run it was made for. A
runner checks it before it starts, so a copy made for another run is refused.
"""
from __future__ import annotations

import datetime
import json
import subprocess
from pathlib import Path

from . import evidence as ev

MARKER = ".hacvsp-work.json"
BLOBS = ("100644", "100755", "120000")
STATES = {" ": "at its recorded commit", "+": "at another commit", "-": "not initialized",
          "U": "in merge conflict"}


def _git(where: Path, *args: str) -> str:
    res = subprocess.run(["git", "-C", str(where), *args], capture_output=True, text=True,
                         env=ev.GIT_OPTIONAL_LOCKS)
    if res.returncode != 0:
        raise ev.EvidenceError(f"git {' '.join(args)} failed in {where}: {res.stderr.strip()[:200]}")
    return res.stdout


def _tracked(where: Path, commit: str) -> int:
    """Files and symlinks the commit holds, not counting its submodules."""
    return sum(1 for line in _git(where, "ls-tree", "-r", commit).splitlines()
               if line.split(" ", 1)[0] in BLOBS)


def _prefix(where: Path) -> str:
    """Where `where` sits below the root of its repository, as git names it,
    without the trailing slash: "" at the root."""
    return _git(where, "rev-parse", "--show-prefix").rstrip("\n").rstrip("/")


def _copy_index(where: Path, dest: Path, commit: str) -> int:
    """Copy the tracked files under `where` into `dest`, and return how many were
    written. They must be as many as the commit holds there. A `where` below the
    repository's root lands at `dest/<where>/`, where it sits in the repository."""
    dest.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(["git", "-C", str(where), "checkout-index", "--all",
                          "--prefix", f"{dest.resolve()}/"],
                         capture_output=True, text=True, env=ev.GIT_OPTIONAL_LOCKS)
    if res.returncode != 0:
        raise ev.EvidenceError(f"git checkout-index failed in {where}: {res.stderr.strip()[:200]}")
    written = sum(1 for p in dest.rglob("*") if p.is_symlink() or p.is_file())
    tracked = _tracked(where, commit)
    if written != tracked:
        raise ev.EvidenceError(f"{dest} holds {written} file(s), and commit {commit[:12]} of "
                               f"{where.name} holds {tracked}")
    return written


def _submodules(where: Path) -> list[tuple[str, str, str]]:
    """(state, commit, path) of each submodule of `where`, as git reports them."""
    out = []
    for line in _git(where, "submodule", "status").splitlines():
        state, rest = line[:1], line[1:]
        named = rest.split(" (", 1)[0].split(" ", 1)
        if state in STATES and len(named) == 2:
            out.append((state, named[0], named[1]))
    return out


def _fill(where: Path, dest: Path, commit: str, record: list, prefix: str = "") -> int:
    """Copy `where` at `commit` into `dest`, submodules included, and note each
    submodule in `record`, by its path from `where`."""
    files = _copy_index(where, dest, commit)
    below = _prefix(where)
    for state, sha, path in _submodules(where):
        entry = {"path": prefix + path, "commit": sha, "copied": state == " "}
        if state != " ":
            entry["state"] = STATES[state]
        record.append(entry)
        if state == " ":
            files += _fill(where / path, dest / below / path, sha, record, prefix=f"{prefix}{path}/")
    return files


def materialize(eng_dir: Path, run_id: str, commit: str) -> dict:
    """Copy the pinned commit into `work/<run_id>/`. Returns what RUN.json records.
    The checkout is read, never written. A copy is made once per run.

    The copy holds what `target/` is: the whole repository, or the one directory
    an engagement made with `--subdir` names. The marker sits in that directory,
    which the CLI mounts as `/work`, so a runner finds it at `$WORK`."""
    eng_dir = Path(eng_dir)
    state = ev.target_state(eng_dir)
    if state["commit"] != commit:
        raise ev.EvidenceError(f"the client checkout is at {state['commit']}, and the run is for {commit}")
    if not state["clean"]:
        raise ev.EvidenceError("the client checkout is not clean, so its index is not the pinned commit")
    work = eng_dir / ev.WORK_REL / run_id
    if work.exists():
        raise ev.EvidenceError(f"{work} exists already. A work copy is made once per run and "
                               f"is never overwritten")
    work.mkdir(parents=True)
    target = Path(eng_dir) / "target"
    submodules: list[dict] = []
    try:
        target_dir = _prefix(target)
        files = _fill(target, work, commit, submodules)
        foundry = work / target_dir / "foundry.toml"
        record = {
            "run_id": run_id,
            "path": f"{ev.WORK_REL}/{run_id}",
            "commit": commit,
            "method": ev.WORK_METHOD,
            "files": files,
            "submodules": submodules,
            "foundry_toml": ev.digest_of(foundry) if foundry.is_file() else None,
            "target_dir": target_dir,
            "created": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        }
        project = work / target_dir
        project.mkdir(parents=True, exist_ok=True)
        (project / MARKER).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    except (ev.EvidenceError, OSError) as exc:
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        work.rename(work.with_name(f"{run_id}.incomplete-{stamp}"))
        raise ev.EvidenceError(f"the pinned commit could not be copied into {work}: {exc}") from exc
    return record


def check_for_run(work: Path, run_id: str) -> dict:
    """The record in a work copy's marker, after checking the copy was made for
    `run_id`. Raises when it was not, or when there is no marker."""
    marker = Path(work) / MARKER
    if not marker.is_file():
        raise ev.EvidenceError(f"{marker} is missing, so {work} is not a work copy the CLI made")
    try:
        record = json.loads(marker.read_text())
    except ValueError as exc:
        raise ev.EvidenceError(f"{marker} is not JSON: {exc}") from exc
    if not isinstance(record, dict) or record.get("run_id") != run_id:
        raise ev.EvidenceError(f"{marker} was made for run {record.get('run_id') if isinstance(record, dict) else record!r}, "
                               f"and this is {run_id}")
    return record
