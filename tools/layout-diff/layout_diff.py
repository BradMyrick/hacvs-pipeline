#!/usr/bin/env python3
"""HACVSP Layout Diff Engine: storage layout preservation & upgrade safety.

Compares two `forge inspect <Contract> storage-layout --json` dumps and:
  * flags any slot/type/offset alteration of pre-existing variables
  * flags insertions before existing variables
  * verifies __gap integrity (gap shrinkage must equal variables added before it)
  * verifies Diamond/ERC-7201 namespace structure is unchanged across versions

Output JSON: {collisions: [...], gap_issues: [...], namespace_issues: [...],
              ok: bool, summary: {...}}
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


def load_layout(path: Path) -> dict:
    return json.loads(path.read_text())


def layout_rows(layout: dict) -> list[dict]:
    """forge storage-layout json: {'storage': [{contract, label, type, offset, slot}]}"""
    rows = layout.get("storage", layout if isinstance(layout, list) else [])
    return rows


def is_gap(row: dict) -> bool:
    """A storage gap: a fixed-size array whose name says gap (`__gap`, `______gap`)."""
    return "gap" in str(row.get("label", "")).lower() and str(row.get("type", "")).startswith("t_array(")


def diff_layouts(base: dict, cur: dict, contract: str) -> dict:
    """Compare two layouts of one contract.

    A variable that existed in the baseline keeps its slot, type and offset, or it
    is a collision. Two things may move: nothing else.

    A gap is the exception, because consuming it is how a contract grows without
    moving anything. A gap may start later and be shorter, by exactly the number
    of variables added in front of it. Those new variables must sit in the part
    of the gap that was given up: between where the gap started and where it
    starts now.
    """
    base_rows = [r for r in layout_rows(base)]
    cur_rows = [r for r in layout_rows(cur)]
    base_names = {r["label"]: r for r in base_rows}
    cur_names = {r["label"]: r for r in cur_rows}

    collisions, gap_issues = [], []

    # 1) pre-existing variables keep slot, type and offset
    for name, brow in base_names.items():
        crow = cur_names.get(name)
        if crow is None:
            collisions.append({"contract": contract, "var": name,
                               "issue": "variable removed from layout"})
            continue
        if is_gap(brow):
            if _slot(crow) < _slot(brow):
                collisions.append({"contract": contract, "var": name,
                                   "issue": f"gap moved earlier: slot {_slot(brow)} -> {_slot(crow)}"})
            continue
        if brow["slot"] != crow["slot"]:
            collisions.append({"contract": contract, "var": name,
                               "issue": f"slot moved {brow['slot']} -> {crow['slot']}"})
        if brow["type"] != crow["type"]:
            collisions.append({"contract": contract, "var": name,
                               "issue": f"type changed {brow['type']} -> {crow['type']}"})
        if str(brow.get("offset")) != str(crow.get("offset")):
            collisions.append({"contract": contract, "var": name,
                               "issue": f"offset changed {brow.get('offset')} -> {crow.get('offset')}"})

    # 2) a new variable goes after every pre-existing variable, or into the part
    #    of a gap that was given up
    floor = max((_slot(r) for n, r in base_names.items() if not is_gap(r)), default=-1)
    given_up = []
    for name, brow in base_names.items():
        crow = cur_names.get(name)
        if crow is not None:
            given_up.append((_slot(brow), _slot(crow)))
    for name, crow in cur_names.items():
        if name in base_names:
            continue
        slot = _slot(crow)
        in_given_up_gap = any(lo <= slot < hi for lo, hi in given_up)
        if slot <= floor and not in_given_up_gap:
            collisions.append({"contract": contract, "var": name,
                               "issue": f"new variable inserted at slot {slot} "
                                        f"<= baseline max slot {floor}"})

    # 3) gap arithmetic: the gap shrinks by exactly the variables added in front of it,
    #    and starts exactly that many slots later
    for name, brow in base_names.items():
        if not is_gap(brow):
            continue
        crow = cur_names.get(name)
        base_len = _array_length(base, brow)
        if crow is None:
            gap_issues.append({"contract": contract,
                               "issue": f"{name} removed in current layout"})
        elif _array_length(cur, crow) is not None and base_len is not None:
            cur_len = _array_length(cur, crow)
            added_in_front = sum(
                1 for n, c in cur_names.items()
                if n not in base_names and _slot(c) < _slot(crow))
            expected = base_len - added_in_front
            if cur_len != expected:
                gap_issues.append({
                    "contract": contract,
                    "issue": f"{name} size {cur_len} != expected {expected} "
                             f"(baseline {base_len} - {added_in_front} added variables)",
                })
            if _slot(crow) != _slot(brow) + added_in_front:
                gap_issues.append({
                    "contract": contract,
                    "issue": f"{name} starts at slot {_slot(crow)}, expected "
                             f"{_slot(brow) + added_in_front} (baseline {_slot(brow)} + "
                             f"{added_in_front} added variables)",
                })

    return {"contract": contract, "collisions": collisions, "gap_issues": gap_issues}


def _slot(row: dict) -> int:
    return int(row["slot"])


def _array_length(layout: dict, row: dict) -> int | None:
    """Length of a fixed-size array, from the type string Foundry writes.

    ``uint256[49]`` is ``t_array(t_uint256)49_storage``. A user-defined element
    nests its own parentheses: ``t_array(t_contract(X)5)49_storage``. Either
    way the length is the last number before the location suffix. A dynamic
    array has none, so None is returned and the gap check does not apply.
    """
    t = str(row.get("type", ""))
    if not t.startswith("t_array("):
        return None
    m = re.search(r"\)(\d+)(?:_storage|_ptr)?$", t)
    return int(m.group(1)) if m else None


def namespaces_in(text: str) -> set:
    """Every ERC-7201 namespace string a source text names."""
    found = set()
    for m in re.finditer(r"([\w.\-]+\.erc7201[\w.\-]*)", text):
        found.add(m.group(1))
    return found


def namespace_issues(base: set, cur: set) -> list[dict]:
    """ERC-7201 namespaces must be identical strings across versions. With no namespace
    at the baseline there is nothing to keep, so a difference says nothing."""
    if not base or base == cur:
        return []
    issues = []
    for ns in sorted(cur - base):
        issues.append({"issue": f"new ERC-7201 namespace introduced: {ns}"})
    for ns in sorted(base - cur):
        issues.append({"issue": f"ERC-7201 namespace removed: {ns}"})
    return issues


def namespace_check(base_src: Path | None, cur_src: Path | None) -> list[dict]:
    """ERC-7201 namespaces must be identical strings across versions."""
    def extract(p):
        if not p or not p.exists():
            return set()
        found = set()
        for f in p.rglob("*.sol"):
            try:
                text = f.read_text()
            except Exception:
                continue
            found |= namespaces_in(text)
        return found
    return namespace_issues(extract(base_src), extract(cur_src))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--current", type=Path, required=True)
    ap.add_argument("--contract", default="?")
    ap.add_argument("--baseline-src", type=Path, default=None)
    ap.add_argument("--current-src", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    base, cur = load_layout(args.baseline), load_layout(args.current)
    report = diff_layouts(base, cur, args.contract)
    report["namespace_issues"] = namespace_check(args.baseline_src, args.current_src)
    report["ok"] = not (report["collisions"] or report["gap_issues"] or report["namespace_issues"])
    report["summary"] = {
        "collisions": len(report["collisions"]),
        "gap_issues": len(report["gap_issues"]),
        "namespace_issues": len(report["namespace_issues"]),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"[layout-diff] {args.contract}: collisions={report['summary']['collisions']} "
          f"gap_issues={report['summary']['gap_issues']} "
          f"ns_issues={report['summary']['namespace_issues']}")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
