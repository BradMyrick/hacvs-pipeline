"""The little a gate needs from solc's legacy AST, as foundry writes it into
build-info. Shapes are pinned by tests/fixtures/forge-1.9.0:

  * `output.sources` is keyed by the source's project-relative path;
  * a contract's own members are in its own `nodes`, so inherited ones are
    not, and its bases are named in `baseContracts[].baseName.name`;
  * a contract's kind is `contractKind`, and a function with no name is a
    constructor, a fallback or a receive.
"""
from __future__ import annotations

import json
import posixpath
import re

from .evidence import EvidenceError

BUILD_INFO = "out/build-info/"
# Functions of a handler contract that are not calls into the protocol.
NOT_HANDLERS = ("test", "invariant", "stateful", "setup", "beforeinvariant", "afterinvariant")
_DOT_SLASH = re.compile(r"^(?:\./)+")


def normalize(path: str) -> str:
    """A source path as one key: project relative, no leading `./`."""
    return posixpath.normpath(_DOT_SLASH.sub("", str(path).strip()))


def load_build_infos(run) -> list[dict]:
    """Every build-info file the run sealed, parsed. Each must hold an AST.
    One that does not parse, or holds none, is an error naming the file.

    That a file sits in out/build-info/ says nothing about what it holds.
    Without --build-info, Foundry 1.9.0 still writes one there, with an id and
    a source map and no output (build-info-stub.json)."""
    data = []
    for rel in run.names(BUILD_INFO):
        try:
            parsed = json.loads(run.text(rel))
        except ValueError as exc:
            raise EvidenceError(f"{rel} is not JSON: {exc}") from exc
        if not isinstance(parsed, dict) or not isinstance(
                (parsed.get("output") or {}).get("sources"), dict):
            raise EvidenceError(
                f"{rel} holds no AST: no output.sources. forge writes a build-info file like "
                f"that when it runs without --build-info. Run it with --build-info")
        data.append(parsed)
    return data


def contracts(build_infos: list[dict]) -> list[tuple[str, dict]]:
    """(source path, contract node) for every contract defined in the build."""
    found = []
    for data in build_infos:
        for source, payload in data["output"]["sources"].items():
            for node in ((payload or {}).get("ast") or {}).get("nodes", []):
                if node.get("nodeType") == "ContractDefinition":
                    found.append((normalize(source), node))
    return found


class Build:
    """The contracts of one build, by name and by file."""

    def __init__(self, build_infos: list[dict]):
        # name -> source path -> node. Two build-info files can carry the same
        # contract; one path keeps it one entry.
        self._by_name: dict[str, dict[str, dict]] = {}
        for source, node in contracts(build_infos):
            name = str(node.get("name") or "")
            self._by_name.setdefault(name, {})[source] = node

    def sources(self, name: str) -> list[str]:
        """The files that define a contract of that name."""
        return sorted(self._by_name.get(name, {}))

    def resolve(self, name: str, path: str | None = None):
        """The node of contract `name`, or None. When more than one file
        defines that name, only the one at `path` answers."""
        candidates = self._by_name.get(name, {})
        if len(candidates) == 1:
            return next(iter(candidates.values()))
        return candidates.get(normalize(path)) if path is not None else None

    def lookup(self, name: str):
        """A contract by name alone, when that name means one contract."""
        candidates = self._by_name.get(name, {})
        return next(iter(candidates.values())) if len(candidates) == 1 else None

    def items(self) -> list[tuple[str, dict]]:
        """(source path, contract node) for every contract in the build."""
        return [(source, node) for by_path in self._by_name.values()
                for source, node in by_path.items()]


def _own_handler_functions(node: dict) -> list[str]:
    names = []
    for fn in node.get("nodes", []) or []:
        if fn.get("nodeType") != "FunctionDefinition":
            continue
        name = str(fn.get("name") or "")
        if fn.get("kind", "function") != "function" or not name:
            continue
        if fn.get("implemented", True) is False:
            continue
        if fn.get("visibility", "internal") not in ("public", "external"):
            continue
        if fn.get("stateMutability", "nonpayable") in ("view", "pure"):
            continue
        if name.lower().startswith(NOT_HANDLERS):
            continue
        names.append(name)
    return names


def handler_functions(node: dict, build: Build) -> list[str]:
    """Functions of a contract that forge can call as handler calls: public or
    external, not view or pure, not a test or a hook. Declared on the contract
    or on a base the build can find. A function the contract overrides is
    listed once."""
    names = _own_handler_functions(node)
    for base in node.get("baseContracts", []) or []:
        base_name = str(((base or {}).get("baseName") or {}).get("name") or "")
        base_node = build.lookup(base_name) if base_name else None
        if base_node is not None and base_node is not node:
            names += [f for f in handler_functions(base_node, build) if f not in names]
    return names
