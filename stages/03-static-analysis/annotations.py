"""Count the Scribble annotations a repository's own sources hold (plan D62).

Scribble is retired from Stage 3. 0.7.10 is its newest release, and on 2026-12-14
it could not process an annotated repository on this toolchain: with the network
it crashed generating its instrumentation metadata ("Missing SourceFile for unit
.../instrumented.sol"), and without the network it could not get a compiler it
supports. The properties the pipeline checks are `test_Proof*` tests. An
annotation the sources hold is therefore a property the client wrote that nothing
in the pipeline ran, and the auditor gets the list.

A line counts when it holds `#if_succeeds`. The sources are the directory the
runner names, `src/`: the one this stage copies for Solhint.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

DIRECTIVE = "#if_succeeds"


def annotations(root: Path, source_dir: str) -> list[dict]:
    """Every line under `root/source_dir` that holds the directive, by file and
    line, in order of path and line. A file that is not UTF-8 is read with its
    errors replaced: the directive is ASCII."""
    top = Path(root) / source_dir
    found = []
    if not top.is_dir():
        return found
    for path in sorted(p for p in top.rglob("*.sol") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            if DIRECTIVE in line:
                found.append({"file": rel, "line": number, "text": line.strip()})
    return found


def record(root: Path, source_dir: str) -> dict:
    """What the run seals: the directory read, the count, the files, each line."""
    found = annotations(root, source_dir)
    return {"source_dir": source_dir, "annotations": len(found),
            "files": sorted({a["file"] for a in found}), "found": found}


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        print("usage: annotations.py PROJECT SOURCE_DIR OUT_JSON", file=sys.stderr)
        return 2
    source_dir = args[1].strip("/")
    written = record(Path(args[0]), source_dir)
    out = Path(args[2])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(written, indent=2, sort_keys=True) + "\n")
    print(f"{written['annotations']} {DIRECTIVE} annotation(s) in {len(written['files'])} "
          f"file(s) under {source_dir}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
