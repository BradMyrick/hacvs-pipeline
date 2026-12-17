"""Run-scoped evidence.

A gate reads artifacts only from the run directory of the run it is given:

  engagements/<slug>/artifacts/runs/<run_id>/
    RUN.json       the envelope. The CLI writes it at launch, the runner finishes it.
    tools.ndjson   one line per tool invocation.
    <stage outputs>

Fail-closed rules baked in here:
  * a run is complete only when RUN.json says so;
  * every artifact a gate reads must have been listed at seal time, and must still
    hash to the value recorded then;
  * nothing here substitutes a default for missing evidence. This module raises
    EvidenceError, and the gate core turns that into a failing check.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import secrets
import subprocess
from pathlib import Path

from . import spec

RUNS_REL = "artifacts/runs"
ARTIFACTS_REL = "artifacts"
META = "RUN.json"
TOOLS = "tools.ndjson"
# The disposable copy of the client's checkout that stages 1 to 12 run in
# (lib/hacvsp/workcopy.py). Stage 14, which assembles the bundle, and Stage 13, which
# records what the auditor wrote, run without one.
WORK_REL = "work"
# Scratch a stage keeps after it ends (Stage 5's copy of the baseline commit, Stage
# 9's mutants) goes beside the copies under the run's id, where no tool compiles it.
SCRATCH_REL = "work/scratch"
WORK_METHOD = "checkout-index"
WORK_STAGES = tuple(range(1, 13))
# `git status` refreshes the index when it can lock it. The client's checkout is read
# only, so git is told not to (git 2.15 and later).
GIT_OPTIONAL_LOCKS = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
RUN_ID_RE = re.compile(r"^\d{8}T\d{6}Z-s\d{2}-[0-9a-f]{6}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
PROFILES = ("audit", "scan")
MODES = ("enforce", "warn")


class EvidenceError(Exception):
    """Missing, stale, unparseable or mismatched evidence."""


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------- locations --

def runs_root(eng_dir: Path) -> Path:
    return Path(eng_dir) / RUNS_REL


def new_run_id(stage: int) -> str:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-s{stage:02d}-{secrets.token_hex(3)}"


def run_dir(eng_dir: Path, run_id: str) -> Path:
    if not RUN_ID_RE.match(str(run_id)):
        raise EvidenceError(f"malformed run id: {run_id!r}")
    return runs_root(eng_dir) / run_id


def write_meta(d: Path, meta: dict) -> None:
    (d / META).write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")


def read_meta(d: Path) -> dict:
    p = d / META
    if not p.exists():
        raise EvidenceError(f"missing {META} in {d.name}")
    try:
        meta = json.loads(p.read_text())
    except ValueError as exc:
        raise EvidenceError(f"{d.name}: {META} unparseable: {exc}") from exc
    if not isinstance(meta, dict):
        raise EvidenceError(f"{d.name}: {META} is not an object")
    return meta


def load_meta(eng_dir: Path, run_id: str) -> dict:
    return read_meta(run_dir(eng_dir, run_id))


def stage_of_run_id(run_id: str) -> int | None:
    """The stage encoded in a run id, or None when the id is malformed."""
    m = RUN_ID_RE.match(str(run_id))
    return int(run_id.split("-s")[1][:2]) if m else None


def list_runs(eng_dir: Path, stage: int | None = None) -> list[dict]:
    """Every run of one stage, oldest first. A run with an unreadable envelope is
    still listed, carrying its error, so it can never slip out of view."""
    root = runs_root(eng_dir)
    if not root.is_dir():
        return []
    out = []
    for d in sorted(root.iterdir()):
        if not d.is_dir() or stage_of_run_id(d.name) is None:
            continue
        if stage is not None and stage_of_run_id(d.name) != stage:
            continue
        entry = {"run_id": d.name, "error": None, "meta": {}}
        try:
            entry["meta"] = read_meta(d)
        except EvidenceError as exc:
            entry["error"] = str(exc)
        out.append(entry)
    return out


def latest_run_id(eng_dir: Path, stage: int) -> str | None:
    runs = list_runs(eng_dir, stage)
    return runs[-1]["run_id"] if runs else None


# ------------------------------------------------------------ toolchain --

def toolchain() -> dict:
    """What the pipeline is right now. A verdict is bound to this."""
    pins = spec.load_pins()
    carried = spec.compilers(pins)
    return {
        "spec_version": spec.load_spec()["version"],
        "tools_image": pins.get("TOOLS_IMAGE", ""),
        "tools_image_digest": pins.get("TOOLS_IMAGE_DIGEST", "UNPINNED"),
        "kontrol_image": pins.get("KONTROL_IMAGE", ""),
        "kontrol_image_digest": pins.get("KONTROL_IMAGE_DIGEST", "UNPINNED"),
        "foundry": pins.get("FOUNDRY_VERSION", ""),
        "solc": carried[0]["version"],
        "solc_carried": [c["version"] for c in carried],
    }


def toolchain_pinned(tc: dict) -> list[str]:
    """Names of the image digests that are not frozen."""
    return [k for k in ("tools_image_digest", "kontrol_image_digest")
            if not tc.get(k) or tc.get(k) == "UNPINNED"]


# ------------------------------------------------------------ target state --

def digest_of(path: Path) -> str | None:
    """The SHA-256 of a file, or None where there is no file."""
    path = Path(path)
    return sha256_file(path) if path.is_file() else None


def target_state(eng_dir: Path) -> dict:
    """HEAD of the client checkout, whether it is clean, and what git lists there as
    untracked or ignored. Raises when git cannot say. Nothing is written: `git status`
    would refresh the index if it could lock it."""
    target = Path(eng_dir) / "target"

    def git(*args: str) -> str:
        res = subprocess.run(["git", "-C", str(target), *args],
                             capture_output=True, text=True, env=GIT_OPTIONAL_LOCKS)
        if res.returncode != 0:
            raise EvidenceError(f"git {' '.join(args)} failed in target: {res.stderr.strip()[:200]}")
        return res.stdout.strip()

    commit = git("rev-parse", "HEAD")
    if not COMMIT_RE.match(commit):
        raise EvidenceError(f"target HEAD is not a 40-hex commit: {commit!r}")
    return {"commit": commit, "clean": git("status", "--porcelain") == "",
            "ignored": git("status", "--porcelain", "--ignored")}


def ignored_digest(listing: str) -> str:
    return hashlib.sha256(listing.encode()).hexdigest()


def checkout_changes(before: dict | None, after: dict | None,
                     ignored_before: str | None = None) -> list[str]:
    """What differs in the client checkout between the start of a run and its end.
    `before` is the reading at the start. A detached run has only the digest of the
    listing from then, as `ignored_before`. A checkout git cannot read after the run
    counts as changed.

    The plain status is not enough: almost every Foundry repository ignores `out/`
    and `cache/`, so a build that wrote there changed nothing git would report
    (the first real repository, 2026-12-11)."""
    if after is None:
        return ["git cannot say what the checkout holds after the run"]
    changes = []
    if not after.get("clean"):
        changes.append("git status is not empty after the run")
    if before is not None and after.get("commit") != before.get("commit"):
        changes.append(f"HEAD is {after.get('commit')} after the run, and was {before.get('commit')}")
    was = before.get("ignored") if before is not None else None
    now = after.get("ignored")
    if was is not None and now is not None and now != was:
        added = sorted(set(now.splitlines()) - set(was.splitlines()))
        gone = sorted(set(was.splitlines()) - set(now.splitlines()))
        changes.append("the paths git lists as untracked or ignored differ after the run: "
                       + "; ".join(added[:3] + [f"gone: {g}" for g in gone[:2]]))
    elif was is None and ignored_before and now is not None \
            and ignored_digest(now) != ignored_before:
        changes.append("the paths git lists as untracked or ignored differ after the run")
    return changes


# ------------------------------------------------------------ run lifecycle --

def start(eng_dir: Path, stage: int, *, commit: str, tree_clean: bool, profile: str,
          mode: str, params: dict | None = None, allow: list[str] | None = None,
          detach: bool = False, ignored_before: str | None = None) -> dict:
    """Write the envelope before anything runs. Returns it. `ignored_before` is the
    digest of what git listed as untracked or ignored in the checkout at the start,
    which a detached run compares against when it ends."""
    if profile not in PROFILES:
        raise EvidenceError(f"unknown profile {profile!r}")
    if mode not in MODES:
        raise EvidenceError(f"unknown mode {mode!r}")
    run_id = new_run_id(stage)
    d = run_dir(eng_dir, run_id)
    if d.exists():  # pragma: no cover - 36 bits of randomness
        raise EvidenceError(f"run directory already exists: {d}")
    d.mkdir(parents=True)
    (d / TOOLS).write_text("")
    meta = {
        "schema": 1,
        "run_id": run_id,
        "stage": stage,
        "status": "launched",
        "started": _now(),
        "finished": None,
        "finalized": None,
        "target": {"commit": commit, "tree_clean_before": tree_clean,
                   "ignored_before": ignored_before},
        "tree_clean_after": None,
        "checkout_changes": None,
        "work": None,
        "toolchain": toolchain(),
        "profile": profile,
        "mode": mode,
        "params": params or {},
        "allow": allow or [],
        "detach": detach,
        "container_id": None,
        "container_running": False,
        "runner_exit": None,
        "artifacts": None,
    }
    write_meta(d, meta)
    return meta


def mark_running(d: Path) -> dict:
    meta = read_meta(d)
    meta["status"] = "running"
    write_meta(d, meta)
    return meta


def _hash_tree(d: Path) -> dict:
    arts = {}
    for p in sorted(d.rglob("*")):
        if not p.is_file() or p == d / META:
            continue
        arts[p.relative_to(d).as_posix()] = {"sha256": sha256_file(p), "bytes": p.stat().st_size}
    return arts


def seal(d: Path) -> dict:
    """The runner's last act. Hash every output, then record that the run completed."""
    meta = read_meta(d)
    meta["artifacts"] = _hash_tree(d)
    meta["status"] = "completed"
    meta["finished"] = _now()
    write_meta(d, meta)
    return meta


def seal_failed(d: Path) -> dict:
    """Seal what exists without claiming completion, so a failed run keeps its evidence."""
    meta = read_meta(d)
    if meta.get("status") == "completed":
        return meta
    meta["artifacts"] = _hash_tree(d)
    meta["status"] = "failed"
    meta["finished"] = meta.get("finished") or _now()
    write_meta(d, meta)
    return meta


def record_container(eng_dir: Path, run_id: str, container_id: str) -> dict:
    """Record the Docker container id for a detached run so refresh() can inspect it."""
    d = run_dir(eng_dir, run_id)
    meta = read_meta(d)
    meta["container_id"] = container_id
    meta["container_running"] = True
    write_meta(d, meta)
    return meta


def work_target_dir(work: dict | None) -> str | None:
    """The directory inside a run's copy that `target/` named, as the run's record
    names it: a path from the copy's root, "" for the root itself. None when the
    record names no such path."""
    value = work.get("target_dir") if isinstance(work, dict) else None
    if not isinstance(value, str) or value.startswith("/") or "\x00" in value:
        return None
    if value and any(part in ("", ".", "..") for part in value.split("/")):
        return None
    return value


def record_work(eng_dir: Path, run_id: str, work: dict) -> dict:
    """Record the disposable copy a run was given (lib/hacvsp/workcopy.py)."""
    d = run_dir(eng_dir, run_id)
    meta = read_meta(d)
    meta["work"] = work
    write_meta(d, meta)
    return meta


def finalize(eng_dir: Path, run_id: str, *, runner_exit: int | None,
             tree_clean_after: bool | None, changes: list | None = None) -> dict:
    """The CLI's last act on a run: record what the container and git reported.
    `changes` says what differed in the client checkout, when something did."""
    d = run_dir(eng_dir, run_id)
    meta = read_meta(d)
    if meta.get("status") != "completed":
        meta["status"] = "failed"
        meta["artifacts"] = meta.get("artifacts") or _hash_tree(d)
        meta["finished"] = meta.get("finished") or _now()
    meta["runner_exit"] = runner_exit
    meta["tree_clean_after"] = tree_clean_after
    meta["checkout_changes"] = list(changes or [])
    meta["container_running"] = False
    meta["finalized"] = _now()
    write_meta(d, meta)
    return meta


def docker_state(container_id: str) -> dict | None:
    """Exit status of a detached container, or None when Docker cannot say."""
    try:
        res = subprocess.run(
            ["docker", "inspect", "--format",
             "{{.State.Status}} {{.State.ExitCode}} {{.State.FinishedAt}}", container_id],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    parts = res.stdout.strip().split()
    if len(parts) != 3:
        return None
    return {"status": parts[0], "exit_code": int(parts[1]), "finished_at": parts[2]}


def refresh(eng_dir: Path, run_id: str) -> dict:
    """Bring a detached run up to date if Docker can tell us how it ended."""
    meta = load_meta(eng_dir, run_id)
    if meta.get("finalized"):
        return meta
    cid = meta.get("container_id")
    if not cid:
        return meta
    state = docker_state(cid)
    if state is None:
        return meta
    d = run_dir(eng_dir, run_id)
    if state["status"] == "running" or state["status"] == "created" or state["status"] == "restarting":
        if not meta.get("container_running"):
            meta["container_running"] = True
            write_meta(d, meta)
        return meta
    try:
        after = target_state(eng_dir)
    except EvidenceError:
        after = None
    changes = checkout_changes(None, after,
                               ignored_before=(meta.get("target") or {}).get("ignored_before"))
    return finalize(eng_dir, run_id, runner_exit=state["exit_code"],
                    tree_clean_after=not changes, changes=changes)


# ------------------------------------------------------------ reading side --

class Run:
    """One run, opened for a gate. Every read goes through the seal."""

    def __init__(self, eng_dir: Path, run_id: str):
        self.eng = Path(eng_dir)
        self.run_id = run_id
        self.dir = run_dir(self.eng, run_id)
        self.meta = load_meta(self.eng, run_id)

    @property
    def stage(self) -> int:
        return int(self.meta.get("stage", 0))

    def sealed(self) -> dict:
        arts = self.meta.get("artifacts")
        if not isinstance(arts, dict):
            raise EvidenceError("run is not sealed: no artifact list in RUN.json")
        return arts

    def verify_seal(self) -> list[str]:
        """Files that no longer match the seal, sealed files that are gone, and files
        added to the run directory after the seal. A run's artifacts are the set the
        runner sealed: one more on disk is not the run that was sealed, whoever put it
        there. No gate reads such a file (every read goes through the seal), so until
        2026-12-18 nothing said it was there."""
        bad = []
        sealed = self.sealed()
        for rel, want in sealed.items():
            p = self.dir / rel
            if not p.is_file():
                bad.append(f"{rel}: missing")
            elif p.stat().st_size != want.get("bytes") or sha256_file(p) != want.get("sha256"):
                bad.append(f"{rel}: changed after seal")
        for p in sorted(self.dir.rglob("*")):
            rel = p.relative_to(self.dir).as_posix()
            if p.is_file() and p != self.dir / META and rel not in sealed:
                bad.append(f"{rel}: added after seal")
        return bad

    def names(self, prefix: str = "") -> list[str]:
        return sorted(r for r in self.sealed() if r.startswith(prefix) and r != TOOLS)

    def has(self, rel: str) -> bool:
        return rel in self.sealed()

    def path(self, rel: str) -> Path:
        if rel not in self.sealed():
            raise EvidenceError(f"artifact not sealed by the run: {rel}")
        return self.dir / rel

    def read_bytes(self, rel: str) -> bytes:
        p = self.path(rel)
        try:
            return p.read_bytes()
        except OSError as exc:
            raise EvidenceError(f"cannot read {rel}: {exc}") from exc

    def text(self, rel: str) -> str:
        try:
            return self.read_bytes(rel).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EvidenceError(f"{rel} is not UTF-8 text: {exc}") from exc

    def json(self, rel: str) -> object:
        raw = self.read_bytes(rel)
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise EvidenceError(f"{rel} unparseable: {exc}") from exc

    def ndjson(self, rel: str) -> list:
        """Every line, parsed. One non-JSON line makes the file unparseable: a
        skipped line in a results file could be the line that reported a failure."""
        out = []
        for n, line in enumerate(self.text(rel).splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except ValueError as exc:
                raise EvidenceError(f"{rel} line {n} is not JSON: {line[:80]!r}") from exc
        if not out:
            raise EvidenceError(f"{rel} holds no JSON line")
        return out

    def tools(self) -> list[dict]:
        if not self.has(TOOLS):
            return []
        out = []
        for line in self.text(TOOLS).splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError as exc:
                raise EvidenceError(f"{TOOLS} unparseable line: {exc}") from exc
            if isinstance(rec, dict):
                out.append(rec)
        return out

    def tools_named(self, name: str) -> list[dict]:
        """Every record of one tool's invocations."""
        return [t for t in self.tools() if str(t.get("name", "?")) == name]

    def tool(self, name: str) -> dict:
        """The one record of one tool's invocation. None recorded, or more than one,
        is an error: a report cannot be tied to one run."""
        found = self.tools_named(name)
        if len(found) != 1:
            raise EvidenceError(
                f"no invocation of {name} is recorded" if not found
                else f"{name} has {len(found)} records, so its report cannot be tied to one run")
        return found[0]

    def published(self, rel: str) -> Path:
        """An engagement-level file (review docs, signatures, published artifacts)."""
        return self.eng / rel


def open_run(eng_dir: Path, stage: int, run_id: str | None = None) -> Run:
    if run_id is None:
        run_id = latest_run_id(eng_dir, stage)
        if run_id is None:
            raise EvidenceError(f"no run recorded for stage {stage}")
    return Run(eng_dir, run_id)


# ------------------------------------------------------------ publishing --

def publish(run: Run) -> dict:
    """Copy a GO run's sealed artifacts to artifacts/<name>, the latest-GO view that
    the UI, the bundle and other stages read. Records what it copied, per stage.
    Removes nothing: a file from an older run stays until Brad clears it."""
    arts = run.sealed()
    dest_root = Path(run.eng) / ARTIFACTS_REL
    copied = []
    for rel in arts:
        if rel == TOOLS:
            continue
        dst = dest_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((run.dir / rel).read_bytes())
        copied.append(rel)
    mpath = dest_root / "PUBLISHED.json"
    manifest = {}
    if mpath.exists():
        try:
            loaded = json.loads(mpath.read_text())
        except ValueError as exc:
            raise EvidenceError(f"artifacts/PUBLISHED.json unparseable: {exc}") from exc
        if not isinstance(loaded, dict):
            raise EvidenceError("artifacts/PUBLISHED.json is not a manifest")
        stages = loaded.get("stages", {})
        if not isinstance(stages, dict):
            raise EvidenceError("artifacts/PUBLISHED.json: 'stages' is not an object")
        manifest = loaded
    manifest.setdefault("stages", {})[str(run.stage)] = {
        "run_id": run.run_id, "published": _now(), "files": copied}
    mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def import_legacy(eng_dir: Path, stage: int) -> dict:
    """Copy a v0.1.0 engagement's fixed-path artifacts/ into a sealed run so the new
    parsers can be checked against them. Always marked allow=['import-legacy'], so
    a gate grades it DRY_RUN at best and never GO."""
    import shutil
    from . import engagement as eng_mod
    from . import handoff as handoff_mod

    eng_dir = Path(eng_dir)
    art_root = eng_dir / ARTIFACTS_REL
    if not art_root.is_dir():
        raise EvidenceError(f"legacy artifacts directory missing: {art_root}")

    meta_cfg = eng_mod.load_meta(eng_dir)
    commit = (meta_cfg.get("target") or {}).get("commit")
    if not COMMIT_RE.match(str(commit or "")):
        raise EvidenceError(f"engagement.json has invalid commit: {commit!r}")
    try:
        state = target_state(eng_dir)
    except EvidenceError:
        state = None
    clean = bool(state and state["clean"])

    meta = start(eng_dir, stage, commit=commit, tree_clean=clean,
                 profile="audit", mode="enforce", allow=["import-legacy"],
                 ignored_before=ignored_digest(state["ignored"]) if state and "ignored" in state else None)
    d = run_dir(eng_dir, meta["run_id"])
    mark_running(d)
    (d / TOOLS).write_text(json.dumps({
        "name": "import-legacy", "exit": 0, "seconds": 0.0,
        "tolerated": False, "reason": "",
    }) + "\n")
    for item in sorted(art_root.iterdir()):
        if item.name in ("runs", "PUBLISHED.json"):
            continue
        dst = d / item.name
        if item.is_dir():
            shutil.copytree(item, dst)
        elif item.is_file():
            shutil.copy2(item, dst)
    if stage == 4 and (d / handoff_mod.AUDIT).is_file() and not (d / handoff_mod.FILE).is_file():
        # The same record a run writes, so an imported audit is judged as a run's is. One
        # that gives no record is left as it is, and the gate refuses it by name.
        handoff_mod.write_if_possible(d / handoff_mod.AUDIT, d / handoff_mod.FILE, eng_dir.name)
    sealed = seal(d)
    # No tool ran, so there is no work copy. The record says so by its method.
    record_work(eng_dir, meta["run_id"], {
        "run_id": meta["run_id"], "path": None, "commit": commit, "method": "import-legacy",
        "files": len(sealed["artifacts"]), "submodules": [], "foundry_toml": None})
    return finalize(eng_dir, meta["run_id"], runner_exit=0, tree_clean_after=clean)
