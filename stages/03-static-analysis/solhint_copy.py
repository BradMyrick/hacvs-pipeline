#!/usr/bin/env python3
"""Give solhint a copy of the sources under src/ that no comment can narrow.

solhint honours comments in the source it lints: `solhint-disable`,
`solhint-disable-line`, `solhint-disable-next-line`,
`solhint-disable-previous-line` and `solhint-enable`. Each of them switches
rules off, and solhint has no flag that turns that off. So Stage 3 never lints
the checkout. This writes a copy in which every one of them is made inert, at
the same relative path and on the same line, and a record of where they are in
the checkout.

Usage: solhint_copy.py SRC_DIR DEST_DIR RECORD_JSON

The copy holds what solhint's own glob, `src/**/*.sol`, finds in the checkout:
every .sol file under SRC_DIR, through symbolic links, and nothing whose name
starts with a dot. Nothing else is copied. A file without a directive is copied
byte for byte.

The record holds, for every file, the SHA-256 of the checkout's bytes and of
the bytes solhint was given, and the file, line and text of each directive.

It fails, and writes no record, when SRC_DIR is missing or holds no .sol file,
when a path it would write lies inside SRC_DIR or holds SRC_DIR, when a
symbolic link loops or a .sol entry cannot be read, or when a rewrite would
move a line.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

DIRECTIVE = re.compile(rb"solhint-(disable|enable)")
INERT = rb"solhint_\1"
SUFFIX = ".sol"
TEXT_WIDTH = 200


def rewrite(data: bytes) -> tuple[bytes, list[int]]:
    """The bytes with each directive made inert, and the lines they are on.

    The two words are what solhint's parser looks for, in any comment. Breaking
    the hyphen leaves no line for it to find. Nothing else moves."""
    out, _ = DIRECTIVE.subn(INERT, data)
    if out.count(b"\n") != data.count(b"\n"):
        raise ValueError("a rewrite would move a line")
    lines = [n for n, line in enumerate(data.split(b"\n"), start=1) if DIRECTIVE.search(line)]
    return out, lines


def sol_files(src: Path) -> list[Path]:
    """Every .sol file under src, as `src/**/*.sol` finds them in solhint 6.2.5:
    through symbolic links to files and to directories, past nothing that starts
    with a dot. The paths are relative to src as the checkout spells them."""
    found: list[Path] = []
    on_the_way_down: set[Path] = set()

    def walk(directory: Path) -> None:
        real = directory.resolve()
        if real in on_the_way_down:
            raise ValueError(f"symbolic link loop at {directory}")
        on_the_way_down.add(real)
        for entry in sorted(directory.iterdir()):
            if entry.name.startswith("."):
                continue
            if entry.is_dir():
                walk(entry)
            elif entry.name.endswith(SUFFIX):
                if not entry.is_file():
                    raise ValueError(f"{entry} is not a file solhint could read")
                found.append(entry)
        on_the_way_down.discard(real)

    walk(src)
    return found


def prepare(src: Path, dest: Path, record: Path) -> dict:
    src = src.resolve()
    dest = dest.resolve()
    record = record.resolve()
    if not src.is_dir():
        raise ValueError(f"{src} is not a directory")
    if src == dest or src in dest.parents or dest in src.parents:
        raise ValueError(f"the copy {dest} and the sources {src} overlap")
    if src == record or src in record.parents or dest == record or dest in record.parents:
        raise ValueError(f"the record {record} lies inside the sources or the copy")
    files = sol_files(src)
    if not files:
        raise ValueError(f"no {SUFFIX} file under {src}")

    entries, directives = [], []
    for path in files:
        rel = path.relative_to(src).as_posix()
        data = path.read_bytes()
        copy, lines = rewrite(data)
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(copy)
        entries.append({"file": rel, "sha256": hashlib.sha256(data).hexdigest(),
                        "copy_sha256": hashlib.sha256(copy).hexdigest()})
        text = data.decode("utf-8", errors="replace").split("\n")
        for number in lines:
            directives.append({"file": rel, "line": number,
                               "text": text[number - 1].rstrip("\r")[:TEXT_WIDTH]})

    out = {
        # A file below is named relative to this directory, as solhint names it
        # under the copy: <source_dir>/<file>.
        "source_dir": src.name,
        "files_copied": len(entries),
        "files_rewritten": sum(e["sha256"] != e["copy_sha256"] for e in entries),
        "files": entries,
        "directives": directives,
    }
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text(json.dumps(out, indent=2) + "\n")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("src", type=Path, help="the checkout's src/, read and never written")
    ap.add_argument("dest", type=Path, help="where the copy goes, outside the checkout")
    ap.add_argument("record", type=Path, help="the JSON record to write")
    args = ap.parse_args(argv)
    try:
        out = prepare(args.src, args.dest, args.record)
    except (OSError, ValueError) as exc:
        print(f"[solhint-copy] {exc}", file=sys.stderr)
        return 1
    print(f"[solhint-copy] {out['files_copied']} .sol files under {args.src}: "
          f"{out['files_rewritten']} with a directive made inert, "
          f"{len(out['directives'])} directive lines. Record: {args.record}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
