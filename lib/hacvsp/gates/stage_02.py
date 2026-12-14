"""Stage 2 gate: deterministic build and bytecode size limits.

The runner measures; this gate decides. Sizes are taken from the per-contract
list and checked here against EIP-170 and EIP-3860. Only contracts under the
source directories can violate: test and mock artifacts are never deployed.

The compiler settings are read from the sealed build-info, which is the
compiler's own record of what it was given (input.settings). Every sealed file
must record them and they must agree. compiler-settings.json, which the runner
writes, is not trusted: when it is sealed, it must say the same.
"""
from __future__ import annotations

from .. import evidence as ev
from .. import solast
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


def _sizes(run: ev.Run):
    contracts = run.json("bytecode-sizes.json").get("contracts")
    if not isinstance(contracts, list) or not contracts:
        raise ev.EvidenceError("bytecode-sizes.json lists no contract")
    on_chain = 0
    bad = {}
    for entry in contracts:
        if not isinstance(entry, dict):
            raise ev.EvidenceError("a contract entry is not an object")
        runtime, initcode = entry.get("runtime_bytes"), entry.get("initcode_bytes")
        if not _count(runtime) or not _count(initcode):
            raise ev.EvidenceError(f"{entry.get('artifact')}: runtime or initcode size is missing")
        if entry.get("on_chain") is not True:
            continue
        on_chain += 1
        faults = []
        if runtime > RUNTIME_LIMIT:
            faults.append(f"EIP-170 ({runtime} > {RUNTIME_LIMIT} bytes)")
        if initcode > INITCODE_LIMIT:
            faults.append(f"EIP-3860 ({initcode} > {INITCODE_LIMIT} bytes)")
        if faults:
            bad[entry.get("artifact")] = faults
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


def evaluate(c: Collector, run: ev.Run) -> None:
    for rel in REQUIRED:
        c.artifact(rel)
    build = c.parse("build.info", lambda: solast.load_build_info_files(run))

    def size_limits():
        on_chain, bad = _sizes(run)
        if not on_chain:
            raise ev.EvidenceError("no contract under the source directories was compiled")
        return not bad, (f"{len(bad)} contract(s) over the size limits: "
                         + "; ".join(f"{k}: {', '.join(v)}" for k, v in list(bad.items())[:3]))

    c.check("bytecode.size_limits", size_limits)
    try:
        on_chain, _ = _sizes(run)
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
