"""Gate core. Every gate is a list of checks over one run.

A stage module exposes `evaluate(c, run)`. It adds checks through the collector and
never puts a default in place of evidence: anything missing, unparseable or
mismatched becomes a failing check, and evaluation carries on, so one run of a gate
reports every problem instead of only the first.

The decision follows the checks. GO only when no blocking check failed and the run
was not a dry run.
"""
from __future__ import annotations

import importlib
import json
from dataclasses import dataclass, field

from . import engagement as eng_mod
from . import evidence as ev
from . import solast
from . import spec
from .spec import GATES_DIR

GO = "GO"
NO_GO = "NO_GO"
DRY_RUN = "DRY_RUN"


def named(items: list, show=None) -> str:
    """`items` by their number and by their first three, each through `show`: the detail
    of a failure that names what it found. Without `show`, each is its own text, cut
    at 160 characters."""
    first = show or (lambda item: str(item)[:160])
    return f"{len(items)}: " + "; ".join(first(item) for item in items[:3])

# Parsed errors that mean the evidence is not what the gate expected. A bug in an
# evaluator lands here too, and fails the gate with its message rather than passing it.
EVIDENCE_ERRORS = (ValueError, KeyError, TypeError, IndexError, AttributeError)


@dataclass
class Check:
    id: str
    ok: bool
    detail: str = ""
    blocking: bool = True


@dataclass
class Verdict:
    stage: int
    run_id: str | None
    checks: list = field(default_factory=list)
    details: dict = field(default_factory=dict)
    dry_run: list = field(default_factory=list)

    @property
    def failures(self) -> list[str]:
        return [f"{c.id}: {c.detail}" for c in self.checks if not c.ok and c.blocking]

    @property
    def warnings(self) -> list[str]:
        return [f"{c.id}: {c.detail}" for c in self.checks if not c.ok and not c.blocking]

    @property
    def evidence(self) -> list[str]:
        return sorted({c.id[len("artifact:"):] for c in self.checks
                       if c.ok and c.id.startswith("artifact:")})

    def decision(self) -> str:
        if self.failures:
            return NO_GO
        if self.dry_run:
            return DRY_RUN
        return GO

    def to_dict(self) -> dict:
        return {
            "decision": self.decision(),
            "run_id": self.run_id,
            "failures": self.failures,
            "warnings": self.warnings,
            "evidence": self.evidence,
            "details": self.details,
            "dry_run": list(self.dry_run),
            "checks": [{"id": c.id, "ok": c.ok, "detail": c.detail,
                        "blocking": c.blocking} for c in self.checks],
        }


class Collector:
    """Collects the checks of one gate over one run."""

    def __init__(self, run: ev.Run):
        self.run = run
        self.checks: list[Check] = []
        self.details: dict = {}
        # Why this run is not evidence, whatever its checks say.
        self.dry_run: list[str] = []

    def add(self, id: str, ok: bool, detail: str = "", blocking: bool = True,
            passed: str = "") -> bool:
        """Record one check, and return whether it passed.

        `detail` says why the check failed. It is kept only when it did fail:
        a passing check never carries the text of a failure it did not have.
        `passed` says what was found when the check passed. It is for a check
        that passes because there was nothing to judge ("no npm project"), or
        one that passes with something a reader must know ("exited 1,
        tolerated"). Nothing else needs it."""
        ok = bool(ok)
        self.checks.append(Check(id, ok, passed if ok else detail, blocking))
        return ok

    def note(self, key: str, value) -> None:
        self.details[key] = value

    def is_dict(self, id: str, obj) -> bool:
        return self.add(id, isinstance(obj, dict), f"expected a JSON object in {id}")

    def is_list(self, id: str, obj) -> bool:
        return self.add(id, isinstance(obj, list), f"expected a JSON array in {id}")

    def check(self, id: str, fn) -> bool:
        """Run fn. It returns a bool, (ok, detail) or (ok, detail, passed),
        which go to `add` as they are named. Any evidence or parsing error
        becomes a failing check that carries the error as its detail."""
        try:
            result = fn()
        except ev.EvidenceError as exc:
            return self.add(id, False, str(exc))
        except EVIDENCE_ERRORS as exc:
            return self.add(id, False, f"{type(exc).__name__}: {exc}")
        if not isinstance(result, tuple):
            return self.add(id, result)
        if len(result) == 2:
            return self.add(id, *result)
        if len(result) == 3:
            return self.add(id, *result[:2], passed=result[2])
        return self.add(id, False, f"the check returned {len(result)} values, not 2 or 3")

    def parse(self, id: str, fn):
        """Run fn and return what it parsed. An evidence or parsing error becomes a
        failing check that carries the error, and the result is None."""
        try:
            return fn()
        except ev.EvidenceError as exc:
            self.add(id, False, str(exc))
        except EVIDENCE_ERRORS as exc:
            self.add(id, False, f"{type(exc).__name__}: {exc}")
        return None

    # ---- run artifacts. Sealed by the runner, hashed, read only through the seal. ----
    def artifact(self, rel: str) -> bool:
        ok = self.run.has(rel)
        return self.add(f"artifact:{rel}", ok,
                        "" if ok else f"not produced by the run: {rel}")

    def json(self, rel: str):
        if not self.artifact(rel):
            return None
        try:
            return self.run.json(rel)
        except ev.EvidenceError as exc:
            self.add(f"artifact:{rel}", False, str(exc))
            return None

    def text(self, rel: str) -> str | None:
        if not self.artifact(rel):
            return None
        try:
            return self.run.text(rel)
        except ev.EvidenceError as exc:
            self.add(f"artifact:{rel}", False, str(exc))
            return None

    def files(self, prefix: str) -> list[str]:
        names = self.run.names(prefix)
        self.add(f"artifacts:{prefix}", bool(names),
                 "" if names else f"no sealed files under {prefix}")
        return names

    # ---- engagement files: review docs, governance, signatures, published copies ----
    def eng_path(self, rel: str):
        return self.run.eng / rel

    def eng_exists(self, rel: str) -> bool:
        ok = self.eng_path(rel).is_file()
        return self.add(f"file:{rel}", ok, "" if ok else f"missing: {rel}")

    def eng_json(self, rel: str):
        if not self.eng_exists(rel):
            return None
        try:
            return json.loads(self.eng_path(rel).read_text())
        except ValueError as exc:
            self.add(f"file:{rel}", False, f"unparseable: {exc}")
            return None

    def eng_text(self, rel: str) -> str | None:
        if not self.eng_exists(rel):
            return None
        return self.eng_path(rel).read_text()


def _tools_recorded(run: ev.Run) -> bool:
    if not run.tools():
        raise ev.EvidenceError("no tool invocation was recorded")
    return True


def dry_run_reasons(run: ev.Run) -> list[str]:
    """Why this run cannot be evidence, whatever its checks say."""
    return [f"escape flag {a}" for a in (run.meta.get("allow") or [])]


def _work_copy(work, run_id: str, commit) -> tuple[bool, str]:
    """Whether the run records a disposable copy of the pinned commit that the stage
    ran in (lib/hacvsp/workcopy.py). Stages 1 to 12 run tools, so they need one. A run
    without it may have run in the client's checkout, which is not evidence.

    A run records one method only, the copy the CLI makes; a run with any other method,
    or none, is refused by name."""
    if not isinstance(work, dict):
        return False, "the run records no work copy, so it may have run in the client's checkout"
    wrong = []
    if work.get("commit") != commit:
        wrong.append(f"it was copied from {str(work.get('commit'))[:12]}, not the run's commit {str(commit)[:12]}")
    if work.get("method") != ev.WORK_METHOD:
        wrong.append(f"its method is {work.get('method')!r}, not {ev.WORK_METHOD!r}")
    if work.get("run_id") != run_id or work.get("path") != f"{ev.WORK_REL}/{run_id}":
        wrong.append(f"it was made for run {work.get('run_id')!r} at {work.get('path')!r}, "
                     f"not {ev.WORK_REL}/{run_id}")
    files = work.get("files")
    if not isinstance(files, int) or isinstance(files, bool) or files <= 0:
        wrong.append(f"it holds {files!r} files")
    if not isinstance(work.get("submodules"), list):
        wrong.append("it says nothing about submodules")
    if ev.work_target_dir(work) is None:
        wrong.append(f"its target directory is {work.get('target_dir')!r}, which is not a path inside the copy")
    return not wrong, "the run's work copy is not one this gate reads: " + "; ".join(wrong)


def carried_compilers() -> list[str]:
    """The compilers the tools image carries, as docker/pins.env names them
    (spec.compilers). The owner ruled on 2026-12-14 that the pins are the one place
    that says so."""
    return [c["version"] for c in spec.compilers()]


def _compiler(run: ev.Run, carried: list) -> tuple[bool, str, list]:
    """(ok, detail, the compilers named) of a run's sealed build-info. Every file must
    record solcVersion, and each must be one the tools image carries.

    forge builds with whatever foundry.toml names and fetches a compiler the image
    lacks over the network, with no check against the pin. On 2026-12-14 a repository
    with `solc_version = "0.8.37"` was built by 0.8.37 with nothing printed, and one
    with no `solc_version` and a pragma only 0.8.29 satisfies was built by 0.8.29
    after "installing solc version "0.8.29"". Both sealed a build-info naming the
    other compiler. So the version in the sealed build-info decides, in every stage
    that seals one (2, 9, 10, 11 and 12): each of them judges bytecode."""
    try:
        build = solast.load_build_info_files(run)
    except ev.EvidenceError as exc:
        return False, f"the sealed build-info cannot be read, so its compiler is unknown: {exc}", []
    used = []
    for name, data in build:
        version = data.get("solcVersion")
        if not isinstance(version, str) or not version.strip():
            return False, f"{name}: build-info does not record solcVersion", used
        used.append(version.strip())
    used = sorted(set(used))
    ok = all(v in carried for v in used)
    return ok, (f"compiled with solc {', '.join(used)}; the tools image carries "
                f"{', '.join(carried) if carried else 'no pinned compiler'}"), used


def compilers_of(run: ev.Run) -> list[str]:
    """The compilers the run's sealed build-info records, read without judging them: the
    shared check build.compiler judges them against the pin. Stage 11 analyses with the one
    the client's build used. A sealed build that cannot be read raises the reader's error:
    an empty list would read as "no compiler", and the truth is that it is unknown."""
    found = set()
    for _, data in solast.load_build_info_files(run):
        version = data.get("solcVersion")
        if isinstance(version, str) and version.strip():
            found.add(version.strip())
    return sorted(found)


def integrity(c: Collector, run: ev.Run, pin) -> None:
    """The checks every stage shares. They bind the evidence to one complete run at
    the pinned commit on the pinned toolchain, run in a disposable copy of the
    checkout and, where the run sealed a build, by a compiler the tools image carries."""
    meta = run.meta

    def seal_intact():
        bad = run.verify_seal()
        if bad:
            raise ev.EvidenceError("; ".join(bad[:5]))
        return True

    c.check("run.seal", seal_intact)
    # Four checks below describe values that read the same whether they pass
    # or fail, so their text goes to both `detail` and `passed`.
    status = meta.get("status")
    c.add("run.completed", status == "completed", f"run status is {status!r}",
          passed=f"run status is {status!r}")
    run_commit = (meta.get("target") or {}).get("commit")
    where = f"run is for {run_commit}, the engagement is pinned at {pin}"
    c.add("run.commit", bool(pin) and run_commit == pin, where, passed=where)
    c.add("run.tree_clean_before",
          (meta.get("target") or {}).get("tree_clean_before") is True,
          "the client checkout was not clean when the run started")
    changes = meta.get("checkout_changes") or []
    c.add("run.tree_clean_after", meta.get("tree_clean_after") is True,
          "the client checkout was changed by the run, or was not checked after it"
          + (f": {'; '.join(str(x) for x in changes[:3])}" if changes else ""))
    if meta.get("stage") in ev.WORK_STAGES:
        c.add("run.work", *_work_copy(meta.get("work"), run.run_id, run_commit))
        c.note("work", meta.get("work"))
    try:
        sealed_build = run.names(solast.BUILD_INFO)
    except ev.EvidenceError:
        # A run that is not sealed cannot say what it sealed. The check on the seal
        # fails the verdict; this one has nothing to read.
        sealed_build = []
    if sealed_build:
        try:
            carried = carried_compilers()
        except ValueError as exc:
            c.add("build.compiler", False, "docker/pins.env does not name the compilers the "
                                           f"tools image carries whole: {exc}")
        else:
            ok, detail, used = _compiler(run, carried)
            c.note("compiler", {"used": used, "carried": carried})
            c.add("build.compiler", ok, detail)

    try:
        now = ev.toolchain()
    except ValueError as exc:
        # A pin that does not name its compilers whole names no toolchain at all.
        c.add("toolchain.pinned", False, "docker/pins.env does not name the compilers the "
                                         f"tools image carries whole: {exc}")
    else:
        unpinned = ev.toolchain_pinned(now)
        c.add("toolchain.pinned", not unpinned, f"image digests not frozen: {unpinned}")
        c.add("run.toolchain", meta.get("toolchain") == now,
              "the run used a different toolchain than the current pins")
    c.add("run.container_finished", not meta.get("container_running"),
          "the runner container is still running")
    rc = meta.get("runner_exit")
    if rc is None and meta.get("status") == "completed":
        # The container's exit was never observed (detached, Docker not reachable
        # since). The run rests on the runner's own completion marker. Say so.
        c.add("run.runner_exit_observed", False,
              "runner exit code was never observed; the run rests on its completion marker",
              blocking=False)
    else:
        c.add("run.runner_exit", rc == 0, f"runner exit code {rc}",
              passed=f"runner exit code {rc}")
    profile = f"profile {meta.get('profile')!r}, mode {meta.get('mode')!r}"
    c.add("run.profile", meta.get("profile") in ev.PROFILES and meta.get("mode") in ev.MODES,
          profile, passed=profile)
    c.note("toolchain", meta.get("toolchain"))

    if c.check("run.tools.recorded", lambda: _tools_recorded(run)):
        for t in run.tools():
            name = str(t.get("name", "?"))
            code = t.get("exit")
            tolerated = t.get("tolerated") is True and bool(t.get("reason"))
            # A tolerated failure passes the check. It must still be read.
            c.add(f"tool:{name}", code == 0 or tolerated,
                  f"{name} exited {code}"
                  + ("" if tolerated else " and the failure was not tolerated"),
                  passed="" if code == 0 else f"{name} exited {code}, tolerated: {t.get('reason')}")


def has_evaluator(n: int) -> bool:
    """Whether stage n has moved behind the run-scoped core."""
    return (GATES_DIR / f"stage_{n:02d}.py").is_file()


def evaluate_engagement(eng_dir, n: int, run_id: str | None = None) -> Verdict:
    """Evaluate stage n of one engagement against one run. Never raises. A stage
    without an evaluator fails by name: it cannot pass, whatever the evidence says."""
    verdict = Verdict(stage=n, run_id=run_id)
    try:
        run = ev.open_run(eng_dir, n, run_id)
    except ev.EvidenceError as exc:
        verdict.checks.append(Check("run.open", False, str(exc)))
        return verdict
    verdict.run_id = run.run_id
    c = Collector(run)
    c.note("stage", n)
    pin = None
    try:
        meta = eng_mod.load_meta(eng_dir)
        pin = meta.get("target", {}).get("commit")
    except (OSError, ValueError, KeyError, AttributeError) as exc:
        c.add("engagement.config", False, f"{type(exc).__name__}: {exc}")
    integrity(c, run, pin)
    if not has_evaluator(n):
        c.add(f"stage.{n:02d}.evaluator", False,
              f"stage {n} has no evaluator in lib/hacvsp/gates; it cannot pass")
    else:
        try:
            module = importlib.import_module(f"hacvsp.gates.stage_{n:02d}")
            module.evaluate(c, run)
        except Exception as exc:  # noqa: BLE001 - a bug in an evaluator must fail its gate
            c.add(f"stage.{n:02d}.error", False, f"{type(exc).__name__}: {exc}")
    verdict.checks = c.checks
    verdict.details = c.details
    verdict.dry_run = dry_run_reasons(run) + c.dry_run
    return verdict
