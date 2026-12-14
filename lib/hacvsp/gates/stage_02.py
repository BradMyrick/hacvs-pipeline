"""Stage 2 gate: deterministic build and bytecode size limits.

The runner measures; this gate decides. Sizes are taken from the per-contract
list and checked here against EIP-170 and EIP-3860. Only contracts under the
source directories can violate: test and mock artifacts are never deployed.

Which contracts those are is decided here, not read from the runner. forge 1.9.0
names an artifact `out/Counter.sol/Counter.json` by the file's name alone, so an
artifact does not say which directory it came from, and on 2026-12-14 the first
end-to-end run marked every contract as not on-chain. The runner now records each
contract's source path, the sealed build-info is keyed by source path, and the
two have to agree: an entry for a contract the build-info does not hold, or one
whose on-chain flag disagrees with where its source lies, fails the gate.

The compiler settings are read from the sealed build-info, which is the
compiler's own record of what it was given (input.settings). Every sealed file
must record them and they must agree. compiler-settings.json, which the runner
writes, is not trusted: when it is sealed, it must say the same.

The compiler is read from the same files, as `solcVersion`, and it must be one
the tools image carries. forge builds with whatever foundry.toml names, and
fetches a compiler the image lacks over the network, with no check against the
pin. On 2026-12-14 a repository with `solc_version = "0.8.37"` was built by
0.8.37 with nothing printed, and one with no `solc_version` and a pragma only
0.8.29 satisfies was built by 0.8.29 after "installing solc version "0.8.29"".
Both sealed a build-info naming the other compiler, and this gate passed them.
"""
from __future__ import annotations

import json

from .. import engagement as eng_mod
from .. import evidence as ev
from .. import solast
# Stage 7's rule for which files are the protocol's own, used as it stands.
from .stage_07 import DEFAULT_SOURCE_DIRS, _protocol
from ..gatecore import Collector

REQUIRED = ("bytecode-sizes.json", "builds.json", "reproducibility.diff",
            "canonical-ast.json", "reproducible-manifest.sha256")
BUILD_INFO = "out/build-info/"
BUILDS = ("out-a", "out-b")
RUNTIME_LIMIT = 24576   # EIP-170
INITCODE_LIMIT = 49152  # EIP-3860
# (flat name, where in build-info's input.settings the compiler records it)
SETTINGS = (("optimizer", ("optimizer", "enabled")), ("runs", ("optimizer", "runs")),
            ("via_ir", ("viaIR",)), ("bytecode_hash", ("metadata", "bytecodeHash")),
            ("evm_version", ("evmVersion",)))


def intake_dirs(c: Collector, run: ev.Run) -> tuple | None:
    """The source directories the intake names, or the default. None when the intake
    names none that can be used (a failing check is added then)."""
    applicability = eng_mod.load_meta(run.eng).get("applicability") or {}
    declared = applicability.get("source_dirs")
    if declared is not None and not c.is_list("intake.source_dirs", declared):
        return None
    dirs = tuple(str(d).strip("/") for d in declared) if declared else DEFAULT_SOURCE_DIRS
    if not dirs or not all(dirs):
        c.add("intake.source_dirs", False, "source_dirs is empty")
        return None
    return dirs


def _held(build: list) -> set[tuple[str, str]]:
    """Every (source path, contract) the sealed build-info holds."""
    held = set()
    for name, data in build:
        contracts = (data.get("output") or {}).get("contracts")
        if not isinstance(contracts, dict):
            raise ev.EvidenceError(f"{name}: output.contracts is missing, so no artifact can be placed")
        for source, named in contracts.items():
            if not isinstance(named, dict):
                raise ev.EvidenceError(f"{name}: output.contracts[{source!r}] is not an object")
            held.update((source, contract) for contract in named)
    return held


def _sizes(run: ev.Run, held: set, source_dirs: tuple):
    contracts = run.json("bytecode-sizes.json").get("contracts")
    if not isinstance(contracts, list) or not contracts:
        raise ev.EvidenceError("bytecode-sizes.json lists no contract")
    on_chain = 0
    bad = {}
    placed = set()
    for entry in contracts:
        if not isinstance(entry, dict):
            raise ev.EvidenceError("a contract entry is not an object")
        runtime, initcode = entry.get("runtime_bytes"), entry.get("initcode_bytes")
        if not _count(runtime) or not _count(initcode):
            raise ev.EvidenceError(f"{entry.get('artifact')}: runtime or initcode size is missing")
        name, source = entry.get("name"), entry.get("source")
        if not isinstance(name, str) or not name.strip() or not isinstance(source, str) or not source.strip():
            raise ev.EvidenceError(f"bytecode-sizes.json: an entry names no contract or no source: "
                                   f"{json.dumps(entry, sort_keys=True)[:160]}")
        if (source, name) not in held:
            raise ev.EvidenceError(f"bytecode-sizes.json lists {name} at {source}, and the sealed "
                                   f"build-info holds no such contract")
        placed.add((source, name))
        on = _protocol(source, source_dirs)
        if entry.get("on_chain") is not on:
            raise ev.EvidenceError(
                f"bytecode-sizes.json marks {name} ({source}) on_chain={entry.get('on_chain')!r}, "
                f"and its source says {on!r} under {', '.join(source_dirs)}, mocks left out")
        if not on:
            continue
        on_chain += 1
        faults = []
        if runtime > RUNTIME_LIMIT:
            faults.append(f"EIP-170 ({runtime} > {RUNTIME_LIMIT} bytes)")
        if initcode > INITCODE_LIMIT:
            faults.append(f"EIP-3860 ({initcode} > {INITCODE_LIMIT} bytes)")
        if faults:
            bad[entry.get("artifact")] = faults
    # Every contract the sealed build-info holds under the source directories has an
    # entry. A list that leaves one out would leave its size unchecked. (When no entry
    # is on-chain at all, the caller says so, which covers this too.)
    if on_chain:
        missing = sorted(f"{name} ({source})" for source, name in held
                         if _protocol(source, source_dirs) and (source, name) not in placed)
        if missing:
            raise ev.EvidenceError(f"bytecode-sizes.json has no entry for {len(missing)} contract(s) "
                                   f"under the source directories: " + "; ".join(missing[:5]))
    return on_chain, bad


def _count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _built_twice(run: ev.Run):
    builds = run.json("builds.json")
    made = builds.get("builds")
    if not isinstance(made, dict) or sorted(made) != sorted(BUILDS):
        raise ev.EvidenceError(f"expected two builds {BUILDS}; got {sorted(made) if isinstance(made, dict) else made!r}")
    for name in BUILDS:
        entry = made[name]
        if not isinstance(entry, dict) or not _count(entry.get("files")) or entry.get("files") == 0:
            raise ev.EvidenceError(f"build {name} produced no files")
    return made


def _compiled(data: dict, name: str) -> dict:
    """The compiler settings one build-info file records, under flat names. A
    setting it does not record is an error naming the file and the setting."""
    settings = (data.get("input") or {}).get("settings")
    if not isinstance(settings, dict):
        raise ev.EvidenceError(f"{name}: build-info has no input.settings")
    found = {}
    for flat, path in SETTINGS:
        node = settings
        for key in path:
            if not isinstance(node, dict) or key not in node:
                raise ev.EvidenceError(
                    f"{name}: input.settings does not record {'.'.join(path)}")
            node = node[key]
        found[flat] = node
    return found


def _settings(c: Collector, run: ev.Run, build: list) -> None:
    """The settings as the compiler recorded them, from every sealed file."""
    each = c.parse("settings.from_build_info", lambda: [_compiled(data, name) for name, data in build])
    if each is None:
        return
    first = each[0]
    differ = [f"{name}: {flat} is {other[flat]!r}, not {first[flat]!r}"
              for (name, _), other in zip(build[1:], each[1:]) for flat, _ in SETTINGS
              if other[flat] != first[flat]]
    c.add("settings.agree", not differ, "; ".join(differ[:3]))
    c.note("compiler_settings", first)
    # The runner's file is optional. Asking for it through the collector would
    # make it a required artifact, so look first.
    if not run.has("compiler-settings.json"):
        return
    written = c.json("compiler-settings.json")
    if not c.is_dict("settings.runner_file_shape", written):
        return
    wrong = [f"{flat}: {written.get(flat)!r}, where build-info says {first[flat]!r}"
             for flat, _ in SETTINGS if written.get(flat) != first[flat]]
    c.add("settings.runner_file", not wrong,
          "compiler-settings.json, which the runner wrote, does not say what build-info "
          "does: " + "; ".join(wrong[:3]))


def _compiler(c: Collector, build: list) -> None:
    """The compiler of the build, from every sealed build-info file. It must be one
    the tools image carries: docker/pins.env names it, the run's toolchain records
    it, and the shared checks bind the two. What was compiled is kept in the
    verdict, as the owner ruled for compiler settings (D20)."""

    def versions():
        found = []
        for name, data in build:
            version = data.get("solcVersion")
            if not isinstance(version, str) or not version.strip():
                raise ev.EvidenceError(f"{name}: build-info does not record solcVersion")
            found.append(version.strip())
        return sorted(set(found))

    used = c.parse("build.compiler", versions)
    if used is None:
        return
    carried = [v for v in (ev.toolchain()["solc"],) if v]
    c.note("compiler", {"used": used, "carried": carried})
    c.add("build.compiler", all(v in carried for v in used),
          f"compiled with solc {', '.join(used)}; the tools image carries "
          f"{', '.join(carried) if carried else 'no pinned compiler'}")


def evaluate(c: Collector, run: ev.Run) -> None:
    for rel in REQUIRED:
        c.artifact(rel)
    build = c.parse("build.info", lambda: solast.load_build_info_files(run))
    source_dirs = intake_dirs(c, run)

    def counted():
        """(on-chain count, contracts over a limit), with every entry placed by the
        sealed build-info."""
        if build is None:
            raise ev.EvidenceError("the sealed build-info cannot be read (see the build.info "
                                   "check), so no contract can be placed under the source directories")
        if source_dirs is None:
            raise ev.EvidenceError("the intake names no usable source directories (see the "
                                   "intake.source_dirs check), so no contract can be placed under them")
        return _sizes(run, _held(build), source_dirs)

    def size_limits():
        on_chain, bad = counted()
        if not on_chain:
            raise ev.EvidenceError("no contract under the source directories was compiled")
        return not bad, (f"{len(bad)} contract(s) over the size limits: "
                         + "; ".join(f"{k}: {', '.join(v)}" for k, v in list(bad.items())[:3]))

    c.check("bytecode.size_limits", size_limits)
    try:
        on_chain, _ = counted()
        c.note("contracts", len(run.json("bytecode-sizes.json")["contracts"]))
        c.note("on_chain_contracts", on_chain)
    except ev.EvidenceError:
        pass

    def built_twice():
        made = _built_twice(run)
        same = (made[BUILDS[0]].get("files") == made[BUILDS[1]].get("files")
                and made[BUILDS[0]].get("contracts") == made[BUILDS[1]].get("contracts"))
        return same, "the two builds produced different numbers of files or contracts"

    c.check("build.twice", built_twice)

    def reproducible():
        if run.text("reproducibility.diff").strip():
            raise ev.EvidenceError("the two builds differ: reproducibility.diff is not empty")
        if run.json("builds.json").get("identical") is not True:
            raise ev.EvidenceError("the runner did not record the two builds as identical")
        return True

    c.check("build.reproducible", reproducible)

    def ast_sources():
        n = len(run.json("canonical-ast.json").get("sources", {}))
        return n > 0, "" if n else "canonical-ast.json contains no sources"

    c.check("ast.sources", ast_sources)

    def manifest():
        lines = [ln for ln in run.text("reproducible-manifest.sha256").splitlines() if ln.strip()]
        if not lines:
            raise ev.EvidenceError("reproducible-manifest.sha256 is empty")
        bad = [ln for ln in lines if len(ln.partition("  ")[0]) != 64]
        if bad:
            raise ev.EvidenceError(f"malformed manifest lines: {bad[:2]}")
        return len(lines), ""

    c.check("build.manifest", manifest)

    if build is not None:
        _settings(c, run, build)
        _compiler(c, build)
