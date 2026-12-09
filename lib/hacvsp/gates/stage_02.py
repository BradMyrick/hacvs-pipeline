"""Stage 2 gate: deterministic build and bytecode size limits.

The runner measures; this gate decides. Sizes are taken from the per-contract
list and checked here against EIP-170 and EIP-3860. Only contracts under the
source directories can violate: test and mock artifacts are never deployed.
"""
from __future__ import annotations

from .. import evidence as ev
from ..gatecore import Collector

REQUIRED = ("bytecode-sizes.json", "builds.json", "reproducibility.diff",
            "canonical-ast.json", "reproducible-manifest.sha256", "compiler-settings.json")
BUILD_INFO = "out/build-info/"
BUILDS = ("out-a", "out-b")
RUNTIME_LIMIT = 24576   # EIP-170
INITCODE_LIMIT = 49152  # EIP-3860
SETTINGS = ("optimizer", "runs", "via_ir", "bytecode_hash", "evm_version")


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


def evaluate(c: Collector, run: ev.Run) -> None:
    for rel in REQUIRED:
        c.artifact(rel)
    c.files(BUILD_INFO)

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

    settings = c.json("compiler-settings.json")
    if settings is not None and c.is_dict("settings.shape", settings):
        absent = [k for k in SETTINGS if k not in settings]
        c.add("settings.recorded", not absent, f"compiler settings not recorded: {absent}")
        c.note("compiler_settings", settings)
