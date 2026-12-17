"""Builders for gate fixtures. Everything here is synthetic: no client, no tool run.

A fixture run is written through the real evidence module (start, seal, finalize),
so a fixture can never describe a run shape the CLI would not produce.
"""
from __future__ import annotations

import contextlib
import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from hacvsp import evidence as ev  # noqa: E402
from hacvsp import gatecore, spec  # noqa: E402

TOOLCHAIN = {
    "spec_version": "v0.2.0",
    "tools_image": "hacvsp-tools:test",
    "tools_image_digest": "sha256:" + "a" * 64,
    "kontrol_image": "hacvsp-kontrol:test",
    "kontrol_image_digest": "sha256:" + "b" * 64,
    "foundry": "v1.9.0",
    "solc": spec.load_pins()["SOLC_VERSION"],
    "solc_carried": [c["version"] for c in spec.compilers()],
}
COMMIT = "c" * 40
OK_TOOL = {"name": "tool", "exit": 0, "seconds": 0.1, "tolerated": False, "reason": ""}


@contextlib.contextmanager
def tmpdir():
    """A temporary directory, gone afterwards."""
    made = tempfile.TemporaryDirectory()
    try:
        yield Path(made.name)
    finally:
        made.cleanup()


@contextlib.contextmanager
def temp(content):
    """A file in the system's temp folder holding `content`, gone afterwards. It sits
    where a tool run through a container can read it."""
    with tmpdir() as d:
        path = d / "payload.json"
        path.write_bytes(raw(content))
        yield path


def raw(content) -> bytes:
    """A string or bytes is written as is. Anything else is JSON."""
    if isinstance(content, bytes):
        return content
    if isinstance(content, str):
        return content.encode()
    return (json.dumps(content, indent=2) + "\n").encode()


class Engagement:
    def __init__(self, root: Path, commit: str = COMMIT):
        self.dir = Path(root) / "engagements" / "demo"
        self.commit = commit
        self.write("engagement.json", {
            "name": "demo",
            "spec_version": TOOLCHAIN["spec_version"],
            "target": {"repo": "https://example.invalid/demo", "commit": commit, "subdir": None},
            "applicability": {},
        })
        for sub in ("artifacts", "governance", "review", "signatures", "target"):
            (self.dir / sub).mkdir(parents=True, exist_ok=True)

    def path(self, rel: str) -> Path:
        return self.dir / rel

    def write(self, rel: str, content) -> Path:
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw(content))
        return p

    def write_all(self, files: dict) -> None:
        for rel, content in files.items():
            self.write(rel, content)

    def run(self, stage: int, files: dict | None = None, tools: list | None = None,
            params: dict | None = None, **kw) -> str:
        return RunBuilder(self, stage,
                         files if files is not None else {},
                         tools if tools is not None else [dict(OK_TOOL)]).build(params=params, **kw)


def config(**updates) -> dict:
    """An engagement.json for the fixture engagement, with `updates` applied.
    `applicability` is merged key by key; every other key is replaced."""
    cfg = {"name": "demo", "spec_version": TOOLCHAIN["spec_version"],
           "target": {"repo": "https://example.invalid/demo", "commit": COMMIT, "subdir": None},
           "applicability": {}}
    for key, value in updates.items():
        if key == "applicability":
            cfg["applicability"] = dict(cfg["applicability"], **value)
        else:
            cfg[key] = value
    return cfg


def work_record(run_id: str, commit: str = COMMIT, **change) -> dict:
    """What `hacvsp stage` records for a run's work copy, in the shape
    lib/hacvsp/workcopy.py writes it. `change` replaces fields."""
    return {"run_id": run_id, "path": f"{ev.WORK_REL}/{run_id}", "commit": commit,
            "method": ev.WORK_METHOD, "files": 7, "submodules": [], "foundry_toml": "a" * 64,
            "target_dir": "",
            "created": "2026-12-14T00:00:00+00:00", **change}


class RunBuilder:
    def __init__(self, eng: Engagement, stage: int, files: dict, tools: list):
        self.eng = eng
        self.stage = stage
        self.files = files
        self.tools = tools

    def build(self, *, outcome: str = "completed", toolchain: dict | None = None,
              commit: str | None = None, runner_exit: int | None = 0, params: dict | None = None,
              tree_clean_before: bool = True, tree_clean_after: bool = True,
              allow: tuple = (), profile: str = "audit", mode: str = "enforce",
              after_seal=None, work="as the CLI records it", changes: list | None = None) -> str:
        """Build one sealed run. `work` is what a stage that runs tools (1 to 12)
        records for its work copy: the default, a dict of fields to replace, or
        False for a run that records none. `changes` is what differed in the
        checkout after the run."""
        tc = toolchain or TOOLCHAIN
        with mock.patch.object(ev, "toolchain", return_value=tc):
            meta = ev.start(self.eng.dir, self.stage, commit=commit or self.eng.commit,
                            tree_clean=tree_clean_before, profile=profile, mode=mode,
                            allow=list(allow), params=params or {})
        run_id = meta["run_id"]
        d = ev.run_dir(self.eng.dir, run_id)
        if self.stage in ev.WORK_STAGES and work is not False:
            found = dict(work_record(run_id, commit or self.eng.commit), **work) if isinstance(work, dict) \
                else work_record(run_id, commit or self.eng.commit)
            ev.record_work(self.eng.dir, run_id, found)
        ev.mark_running(d)
        (d / ev.TOOLS).write_text("".join(json.dumps(t) + "\n" for t in self.tools))
        for rel, content in self.files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(raw(content))
        if outcome == "running":
            return run_id
        if outcome == "completed":
            ev.seal(d)
        else:
            ev.seal_failed(d)
        if after_seal is not None:
            after_seal(d)
        if tree_clean_after is False and changes is None:
            changes = ["git status is not empty after the run"]
        ev.finalize(self.eng.dir, run_id, runner_exit=runner_exit,
                    tree_clean_after=tree_clean_after, changes=changes)
        return run_id


def evaluate(eng: Engagement, stage: int, run_id: str | None = None,
             toolchain: dict | None = None) -> gatecore.Verdict:
    with mock.patch.object(ev, "toolchain", return_value=toolchain or TOOLCHAIN):
        return gatecore.evaluate_engagement(eng.dir, stage, run_id)


def failed_ids(verdict: gatecore.Verdict) -> set[str]:
    return {c.id for c in verdict.checks if not c.ok and c.blocking}


# ---- the AiWrangler trail a Stage 13 fixture carries (PR 4, D66) --------------------
# Stage 13's gate reads the engagement's trail: lib/hacvsp/acks.py, assess(). A fixture
# engagement carries a passing one, built from a real record of @kodr/aiwrangler 0.1.7:
# the egress-off check, which lists exactly TRAIL_LISTED. The engagement is a repository of
# its own with everything committed but those two files, as a real one is at a sign-off.
TRAIL_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "aiwrangler-0.1.7"
TRAIL_NOW = "2026-12-16T00:00:00+00:00"
GIT_IDENTITY = {"GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
TRAIL_LISTED = {"intake.md": "# Intake\n\nAnswered with the client.\n",
                "review/triage.md": "# Triage\n\nNothing is open.\n"}
_TRAIL_FILES: dict | None = None


def trail_files() -> dict:
    """The files of a passing trail for the fixture engagement "demo": the ledger (the real
    egress-off record), the config, the two files that record lists, and the export of
    them. Built once, in a temporary directory, so the export's bytes never change and a
    fixture's signature can bind its digest."""
    global _TRAIL_FILES
    if _TRAIL_FILES is None:
        from hacvsp import acks, aiwrangler, signing
        with tmpdir() as d:
            eng = Engagement(d)
            ledger = (TRAIL_FIXTURES / "egress-off.jsonl").read_text()
            eng.write(acks.DEFAULT_LEDGER, ledger)
            eng.write(acks.CONFIG, json.dumps(aiwrangler.config(eng.dir), indent=2, sort_keys=True) + "\n")
            for rel, text in TRAIL_LISTED.items():
                eng.write(rel, text)
            _TRAIL_FILES = {acks.DEFAULT_LEDGER: ledger,
                            acks.CONFIG: json.dumps(aiwrangler.config(eng.dir), indent=2, sort_keys=True) + "\n",
                            **TRAIL_LISTED,
                            signing.ACKS: acks.render(acks.export(eng.dir, TRAIL_NOW))}
    return dict(_TRAIL_FILES)


def trail_listed(records: list[str]) -> dict:
    """A content for each file the latest check of `records` lists; nothing with no check."""
    checks = [json.loads(line) for line in records if json.loads(line).get("kind") == "check"]
    if not checks:
        return {}
    return {entry["path"]: f"content of {entry['path']}\n" for entry in checks[-1]["files"]}


def settle_trail(eng: Engagement, leave: tuple = tuple(TRAIL_LISTED)) -> None:
    """Make the fixture engagement what the gate reads: a repository of its own, with one
    commit of everything but the files its latest check lists. Idempotent."""
    env = {**os.environ, **GIT_IDENTITY}

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(eng.dir), *args], check=True, capture_output=True, env=env)

    if not (eng.dir / ".git").exists():
        git("init", "-q", "-b", "main")
    git("add", "-A")
    if leave:  # with no pathspec git reset would unstage everything
        git("reset", "-q", "--", *leave)
    git("commit", "-q", "--allow-empty", "-m", "the fixture, settled")


class FixtureCase(unittest.TestCase):
    """A temporary directory, and builders for an engagement and one sealed run."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._n = 0

    def tearDown(self):
        self._tmp.cleanup()

    def build(self, stage: int, files: dict | None = None, tools: list | None = None,
              params: dict | None = None, run: dict | None = None, **eng_kw):
        """Build one run of `files`, after writing `eng_kw` into the engagement.

        `eng_kw` is engagement files, by path. `params` is what the runner was
        given (RUN.json params). `run` is options of the run itself, the ones
        RunBuilder.build takes: outcome, tree_clean_after, runner_exit, allow,
        work (the run's record of its work copy, or False for none) and changes.

        A run option passed at the top level would be written as a file and
        the run built healthy, so a test would pass or fail for another reason
        than the one it names. That is an error.
        """
        dropped = sorted(set(eng_kw) & set(inspect.signature(RunBuilder.build).parameters))
        if dropped:
            raise TypeError(f"run options go in build(run={{...}}), not as engagement files: {dropped}")
        self._n += 1
        eng = Engagement(self.root / f"case-{self._n}")
        for rel, content in eng_kw.items():
            eng.write(rel, content)
        run_id = eng.run(stage, files, tools, params=params, **(run or {}))
        if (eng.dir / ".aiwrangler" / "ledger.jsonl").is_file():
            settle_trail(eng)  # a fixture that carries the trail is settled before it is read
        return eng, run_id

    def decision(self, stage: int, files: dict | None = None, **eng_kw) -> str:
        eng, run_id = self.build(stage, files, **eng_kw)
        return evaluate(eng, stage, run_id).decision()
