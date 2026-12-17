"""Mythril's py-solc-x must list exactly the compilers docker/pins.env carries, no more.

Used twice by docker/hacvsp-tools.Dockerfile, both times with no network: once where
Mythril is installed, and once at the end, before the compiler check. Exits 1 naming both
lists when they differ. usage: solcx_lists.py PINS_ENV
"""
import pathlib
import sys

def order(version: str) -> list[int]:
    return [int(part) for part in version.split(".")]


pins = dict(line.split("=", 1) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()
            if "=" in line and not line.startswith("#"))
carried = sorted(pins["SOLC_VERSIONS"].replace('"', "").split(), key=order)
if not carried:
    sys.exit(f"SOLC_VERSIONS lists no compiler in {sys.argv[1]}")

import solcx  # noqa: E402  (Mythril's own environment)

installed = sorted((str(version) for version in solcx.get_installed_solc_versions()), key=order)
if installed != carried:
    sys.exit(f"py-solc-x lists {installed}, and the pin carries {carried}")
print(f"py-solc-x lists exactly the compilers the pin carries: {', '.join(carried)}")
