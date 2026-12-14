"""Builders for gate fixtures. Everything here is synthetic: no client, no tool run.

A fixture run is written through the real evidence module (start, seal, finalize),
so a fixture can never describe a run shape the CLI would not produce.
"""
from __future__ import annotations

import contextlib
import inspect
import json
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
    "solc": "0.8.38",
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
              after_seal=None) -> str:
        tc = toolchain or TOOLCHAIN
        with mock.patch.object(ev, "toolchain", return_value=tc):
            meta = ev.start(self.eng.dir, self.stage, commit=commit or self.eng.commit,
                            tree_clean=tree_clean_before, profile=profile, mode=mode,
                            allow=list(allow), params=params or {})
        d = ev.run_dir(self.eng.dir, meta["run_id"])
        ev.mark_running(d)
        (d / ev.TOOLS).write_text("".join(json.dumps(t) + "\n" for t in self.tools))
        for rel, content in self.files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(raw(content))
        if outcome == "running":
            return meta["run_id"]
        if outcome == "completed":
            ev.seal(d)
        else:
            ev.seal_failed(d)
        if after_seal is not None:
            after_seal(d)
        ev.finalize(self.eng.dir, meta["run_id"], runner_exit=runner_exit,
                    tree_clean_after=tree_clean_after)
        return meta["run_id"]


def evaluate(eng: Engagement, stage: int, run_id: str | None = None,
             toolchain: dict | None = None) -> gatecore.Verdict:
    with mock.patch.object(ev, "toolchain", return_value=toolchain or TOOLCHAIN):
        return gatecore.evaluate_engagement(eng.dir, stage, run_id)


def failed_ids(verdict: gatecore.Verdict) -> set[str]:
    return {c.id for c in verdict.checks if not c.ok and c.blocking}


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
        RunBuilder.build takes: outcome, tree_clean_after, runner_exit, allow.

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
        return eng, eng.run(stage, files, tools, params=params, **(run or {}))

    def decision(self, stage: int, files: dict | None = None, **eng_kw) -> str:
        eng, run_id = self.build(stage, files, **eng_kw)
        return evaluate(eng, stage, run_id).decision()
