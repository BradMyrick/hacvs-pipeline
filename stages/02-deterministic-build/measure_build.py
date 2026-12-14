#!/usr/bin/env python3
"""Measure one forge build, and record what Stage 2's gate reads.

Usage: measure_build.py PROJECT_ROOT OUT_A OUT_B ARTIFACTS_DIR IDENTICAL ENGAGEMENT_JSON

Writes into ARTIFACTS_DIR:
  bytecode-sizes.json      every contract of the first build: its name, its artifact,
                           its source path, its two sizes, and whether it is protocol source
  builds.json              file and contract counts of both builds
  out/build-info/*.json    the build-info of the first build, sealed for the gate
  canonical-ast.json       the AST of every source, keyed by path relative to the project
  compiler-settings.json   what the first build-info records of input.settings

How forge 1.9.0 names things (tests/fixtures/forge-1.9.0, and the run of 2026-12-14):
an artifact is `out/<SourceFile>.sol/<Contract>.json`, named by the file's name alone
and not by its directory. `src/Counter.sol` lands in `out/Counter.sol/`. So an
artifact says where it came from only through `metadata.settings.compilationTarget`,
which is `{"<source path>": "<contract>"}`. An artifact without it is an error, never
a contract placed nowhere.

Protocol source is a file under one of the source directories the intake names
(`applicability.source_dirs`, `src` by default), with mocks left out. The gate
derives the same from the sealed build-info and refuses a disagreement.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

HEX = re.compile(r"^0x[0-9a-fA-F]*$")
DEFAULT_SOURCE_DIRS = ("src",)


def source_dirs(engagement_json: Path) -> tuple[str, ...]:
    """The source directories the intake names, or the default."""
    data = json.loads(Path(engagement_json).read_text())
    declared = (data.get("applicability") or {}).get("source_dirs")
    if declared is None:
        return DEFAULT_SOURCE_DIRS
    if not isinstance(declared, list) or not declared or any(
            not isinstance(d, str) or not d.strip("/") for d in declared):
        raise ValueError(f"{engagement_json}: applicability.source_dirs is {declared!r}, "
                         f"not a list of directories")
    return tuple(d.strip("/") for d in declared)


def is_protocol(source: str, dirs: tuple[str, ...]) -> bool:
    """A file under a source directory, and not a mock."""
    return "mocks" not in source.split("/") and any(
        source == d or source.startswith(d + "/") for d in dirs)


def held(root: Path) -> set[tuple[str, str]]:
    """Every (source path, contract) the build-info under `root` names."""
    found = set()
    for info in sorted((root / "build-info").glob("*.json")):
        data = json.loads(info.read_text())
        for source, named in ((data.get("output") or {}).get("contracts") or {}).items():
            found.update((source, name) for name in (named or {}))
    return found


def _placed(data: dict, artifact: Path, built: set) -> tuple[str, str] | None:
    """(source path, contract name), from where the artifact says it came from, or
    None for an artifact that is no contract of the build.

    forge writes artifacts of its own into every build, such as console2.sol/console2.json.
    They carry no metadata and no source of the project defines them, so they are left
    out. An artifact that cannot be placed while a contract of the build has its name
    is an error: it would be a contract counted nowhere."""
    target = ((data.get("metadata") or {}).get("settings") or {}).get("compilationTarget")
    well = (isinstance(target, dict) and len(target) == 1
            and all(isinstance(v, str) and v.strip() for pair in target.items() for v in pair))
    if not well:
        if not any(name == artifact.stem for _, name in built):
            return None
        raise ValueError(f"{artifact}: metadata.settings.compilationTarget is "
                         f"{json.dumps(target)[:120]}, not one source path and one contract")
    return next(iter(target.items()))


def _size(obj, what: str, artifact: Path) -> int:
    if not isinstance(obj, str) or not HEX.match(obj):
        raise ValueError(f"{artifact}: {what} is not a hex string")
    return (len(obj) - 2) // 2


def contracts(root: Path, label: str, dirs: tuple[str, ...], built: set | None = None) -> list[dict]:
    """One entry per contract artifact of the build under `root`, in path order."""
    built = held(root) if built is None else built
    found = []
    for artifact in sorted(root.rglob("*.json"), key=lambda p: p.relative_to(root).as_posix()):
        if "build-info" in artifact.relative_to(root).parts:
            continue
        try:
            data = json.loads(artifact.read_text())
        except ValueError as exc:
            raise ValueError(f"{artifact} is not JSON: {exc}") from exc
        if not isinstance(data, dict) or not ("deployedBytecode" in data or "bytecode" in data):
            continue
        place = _placed(data, artifact, built)
        if place is None:
            continue
        source, name = place
        rel = artifact.relative_to(root).as_posix()
        found.append({
            "name": name,
            "artifact": f"{label}/{rel}",
            "source": source,
            "on_chain": is_protocol(source, dirs),
            "runtime_bytes": _size((data.get("deployedBytecode") or {}).get("object"),
                                   "deployedBytecode.object", artifact),
            "initcode_bytes": _size((data.get("bytecode") or {}).get("object"),
                                    "bytecode.object", artifact),
        })
    if not found:
        raise ValueError(f"{root} holds no contract artifact")
    return found


def count_build(root: Path) -> dict:
    files = [p for p in root.rglob("*") if p.is_file()]
    names = 0
    for artifact in files:
        if artifact.suffix != ".json" or "build-info" in artifact.relative_to(root).parts:
            continue
        try:
            data = json.loads(artifact.read_text())
        except ValueError:
            continue
        if isinstance(data, dict) and ("deployedBytecode" in data or "bytecode" in data):
            names += 1
    return {"files": len(files), "contracts": names}


def record(project: Path, out_a: Path, out_b: Path, artifacts: Path,
           identical: bool, engagement_json: Path) -> dict:
    dirs = source_dirs(engagement_json)
    artifacts.mkdir(parents=True, exist_ok=True)
    built = held(out_a)
    if not built:
        raise ValueError(f"{out_a / 'build-info'}: no build-info file names a contract")
    found = contracts(out_a, "out-a", dirs, built)
    missing = sorted(f"{name} ({source})" for source, name in built
                     if is_protocol(source, dirs) and (source, name) not in {(f["source"], f["name"]) for f in found})
    if missing:
        raise ValueError(f"the build defines {len(missing)} contract(s) under {', '.join(dirs)} "
                         f"with no artifact: " + "; ".join(missing[:5]))
    (artifacts / "bytecode-sizes.json").write_text(json.dumps({"contracts": found}, indent=2) + "\n")

    builds = {"builds": {"out-a": count_build(out_a), "out-b": count_build(out_b)},
              "identical": identical}
    (artifacts / "builds.json").write_text(json.dumps(builds, indent=2, sort_keys=True) + "\n")

    sealed = artifacts / "out" / "build-info"
    sealed.mkdir(parents=True, exist_ok=True)
    for bi in sorted((out_a / "build-info").glob("*.json")):
        shutil.copy2(bi, sealed / bi.name)
    if not any(sealed.glob("*.json")):
        raise ValueError(f"{out_a / 'build-info'} holds no build-info file")

    canon = {"sources": {}}
    settings = None
    for bi in sorted(sealed.glob("*.json")):
        data = json.loads(bi.read_text())
        if settings is None:
            raw = (data.get("input") or {}).get("settings")
            if not isinstance(raw, dict):
                raise ValueError(f"{bi.name}: input.settings is missing")
            optimizer, metadata = raw.get("optimizer") or {}, raw.get("metadata") or {}
            settings = {"optimizer": optimizer.get("enabled"), "runs": optimizer.get("runs"),
                        "via_ir": raw.get("viaIR"), "bytecode_hash": metadata.get("bytecodeHash"),
                        "evm_version": raw.get("evmVersion")}
        for name, src in (data.get("output") or {}).get("sources", {}).items():
            rel = str(Path(name).relative_to(project)) if str(name).startswith(str(project) + "/") else name
            canon["sources"][rel] = src.get("ast", {})
    if not canon["sources"]:
        raise ValueError("no AST in any build-info file: build with --build-info")
    (artifacts / "canonical-ast.json").write_text(json.dumps(canon, sort_keys=True, indent=1) + "\n")
    (artifacts / "compiler-settings.json").write_text(
        json.dumps(settings, indent=2, sort_keys=True) + "\n")
    on_chain = sum(entry["on_chain"] for entry in found)
    return {"contracts": len(found), "on_chain": on_chain, "source_dirs": list(dirs)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", type=Path)
    ap.add_argument("out_a", type=Path)
    ap.add_argument("out_b", type=Path)
    ap.add_argument("artifacts", type=Path)
    ap.add_argument("identical", choices=["true", "false"])
    ap.add_argument("engagement_json", type=Path)
    args = ap.parse_args(argv)
    try:
        out = record(args.project, args.out_a, args.out_b, args.artifacts,
                     args.identical == "true", args.engagement_json)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"[measure-build] {exc}", file=sys.stderr)
        return 1
    print(f"[measure-build] {out['contracts']} contracts, {out['on_chain']} under "
          f"{', '.join(out['source_dirs'])} (protocol source, mocks left out)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
