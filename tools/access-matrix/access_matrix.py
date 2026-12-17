#!/usr/bin/env python3
"""HACVSP Access Matrix Extractor: AST entry points and their guards.

Extracts every public and external function of each protocol contract with its
guards, classifies the roles allowed (a heuristic, confirmed by the auditor at
Stage 13), detects pausable and timelock properties, and emits:
  * artifacts/ACCESS_CONTROL_MATRIX.json  (machine)
  * artifacts/ACCESS_CONTROL_MATRIX.md    (for the auditor)
  * test/access-control/GeneratedAccessMatrix.t.sol (assertion harness)

A function is PUBLIC only when nothing on it checks the sender: no modifier that
does, no comparison of msg.sender or tx.origin in its body, and no call to a
function that does. A guard this tool fails to see shows up as a PUBLIC
state-changing row, which Stage 13 requires the auditor to ratify.

Shapes are those of the legacy AST solc writes into foundry build-info. They are
pinned by tests/fixtures/forge-1.9.0.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path



ZERO_VALUES = {
    "address": "address(0)", "address payable": "address(0)",
    "bool": "false", "string": '""', "bytes": '""',
}


ROLE_PATTERNS = [
    (re.compile(r"onlyowner|onlyadmin|_?auth(?:orize)?$|checkowner|isowner|^(?:_?owner|admin|authority)$", re.I), "OWNER"),
    (re.compile(r"onlyrole|hasrole|requiresrole|getrole|isrole|checkrole|\brole\b", re.I), "ROLE"),
    (re.compile(r"onlytimelock|timelock", re.I), "TIMELOCK"),
    (re.compile(r"onlyguardian|guardian", re.I), "GUARDIAN"),
    (re.compile(r"onlypauser|onlyemergency|emergency", re.I), "EMERGENCY"),
    (re.compile(r"onlyminter|onlyburner|onlyoperator|onlystrategy|onlymanager|onlyvault|onlycontroller|operator", re.I), "OPERATOR"),
]
# A callee named like this is treated as an access check even when its body is not
# in the build (for example, inherited from a dependency that was not compiled in).
GUARD_CALLEE = re.compile(
    r"only|auth|guard|permission|whitelist|allow(?!ance)|_?check(?!(sum|point))"
    r"|^(is|can)[A-Z_]", re.I)
# A call that hands msg.sender or tx.origin to a function named like this is an
# access check: the callee answers a yes or no about the sender. Narrow on
# purpose. `_transfer(msg.sender, to, amount)` also passes the sender along, and
# that is not a check.
AUTH_PREDICATE = re.compile(r"^(?:_)?(has|is|can|check|allow(?!ance)|whitelist|only)", re.I)
# Calls that are language statements or failures, never checks.
NOT_A_CHECK = ("require", "revert", "assert", "return", "emit", "new", "type", "keccak256",
               "abi", "super", "block", "msg", "tx", "address", "payable", "uint", "int")
SKIP_KINDS = ("interface", "library")


def type_str(type_name: dict) -> str:
    """solc AST type: typeDescriptions.typeString (0.8.x) with description fallback."""
    td = (type_name or {}).get("typeDescriptions", {}) or {}
    return td.get("typeString") or (type_name or {}).get("description") or ""


def iter_nodes(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
        elif isinstance(n, list):
            stack.extend(n)


def contract_kind(node: dict) -> str:
    """solc's legacy AST (the one in build-info) names it contractKind."""
    return node.get("contractKind") or node.get("kind") or "contract"


def is_sender(node: dict) -> str:
    """'', 'sender' or 'origin': what a node refers to when it is msg.sender or tx.origin."""
    if node.get("nodeType") != "MemberAccess":
        return ""
    base = node.get("expression") or {}
    if base.get("nodeType") == "Identifier" and base.get("name") == "msg" and node.get("memberName") == "sender":
        return "sender"
    if base.get("nodeType") == "Identifier" and base.get("name") == "tx" and node.get("memberName") == "origin":
        return "origin"
    return ""


def touches_sender(body) -> bool:
    return any(is_sender(n) for n in iter_nodes(body or {}))


def _short(node: dict) -> str:
    """A name for what msg.sender is compared with, or called."""
    t = node.get("nodeType") if node else None
    if t == "Identifier":
        return node.get("name") or "?"
    if t == "MemberAccess":
        return node.get("memberName") or "?"
    if t == "FunctionCall":
        callee = node.get("expression") or {}
        name = callee.get("name") or callee.get("memberName") or "?"
        args = node.get("arguments") or []
        first = (args[0].get("name") if args and isinstance(args[0], dict) else None) or ""
        return f"{name}({first})" if first else f"{name}()"
    if t == "Literal":
        return "constant"
    return t or "?"


def role_for(label: str) -> str:
    for rx, role in ROLE_PATTERNS:
        if rx.search(label):
            if role == "ROLE":
                m = re.search(r"[A-Z][A-Z0-9_]{2,}", label)
                return f"ROLE({m.group(0)})" if m else "ROLE"
            return role
    return f"SENDER-CHECK({label})"


def modifier_names(fn: dict) -> list[str]:
    names = []
    for mod in fn.get("modifiers") or []:
        mnode = mod.get("modifierName") or {}
        name = mnode.get("name") if isinstance(mnode, dict) else mnode
        if not name and isinstance(mnode, dict):
            name = (mnode.get("namePath") or {}).get("name", "")
        if name:
            names.append(name)
    return names


def guards_of(fn: dict, sources: list[dict]) -> list[dict]:
    """Every access check on a function.

    Three kinds, and a function is not public if it has any of them:
      modifier:   applied to the function, and either its body refers to the
                  sender or its name says what it checks (onlyOwner, onlyRole).
      comparison: the function's body compares msg.sender or tx.origin with
                  something. In the AST that build-info carries, that is a
                  BinaryOperation.
      call:       the body calls a function whose own body refers to the sender
                  (an internal check such as _checkOwner), wherever that
                  function is defined in the build.
    """
    found = []

    # Definitions anywhere in the build, by name. Inherited modifiers and internal
    # check functions live in other files as often as in this one.
    modifier_bodies: dict = {}
    function_bodies: dict = {}
    error_names: set = set()
    for ast in sources:
        for node in iter_nodes(ast):
            if node.get("nodeType") == "ModifierDefinition":
                modifier_bodies.setdefault(node.get("name"), node.get("body"))
            elif node.get("nodeType") == "FunctionDefinition" and node.get("name"):
                function_bodies.setdefault(node["name"], []).append(node.get("body"))
            elif node.get("nodeType") == "ErrorDefinition":
                error_names.add(node.get("name"))

    for name in modifier_names(fn):
        role = role_for(name)
        named = not role.startswith("SENDER-CHECK")
        # A modifier is an access check when its name says what it checks, or when
        # its body refers to the sender under any other name.
        if named or touches_sender(modifier_bodies.get(name)):
            found.append({"kind": "modifier", "name": name,
                          "role": role if named else f"SENDER-CHECK({name})"})

    for node in iter_nodes(fn.get("body") or {}):
        if node.get("nodeType") == "BinaryOperation":
            sides = [node.get("leftExpression"), node.get("rightExpression")]
            via = [is_sender(side) for side in sides]
            if any(via):
                other = sides[1] if via[0] else sides[0]
                label = _short(other)
                found.append({"kind": "comparison", "via": next(v for v in via if v),
                              "operator": node.get("operator"), "with": label,
                              "role": role_for(label)})
        elif node.get("nodeType") == "FunctionCall":
            callee = node.get("expression") or {}
            if callee.get("nodeType") != "Identifier":
                continue
            name = callee.get("name") or ""
            if name == fn.get("name") or name in error_names or name.split(".")[-1] in NOT_A_CHECK:
                continue
            args = node.get("arguments") or []
            # The sender is handed to a function that answers a yes or no about it:
            # require(hasRole(ADMIN_ROLE, msg.sender)).
            asked_about_sender = any(is_sender(a) for a in args) and bool(AUTH_PREDICATE.search(name))
            bodies = function_bodies.get(name)
            # Or the callee's own body refers to the sender, wherever it is defined.
            checks_sender = bodies is not None and any(touches_sender(b) for b in bodies)
            if asked_about_sender or checks_sender:
                role = role_for(name)
                first = next((a.get("name") for a in args if isinstance(a, dict) and a.get("name")), "")
                if re.search(r"role", name, re.I) and re.search(r"ROLE", first or ""):
                    role = f"ROLE({first})"
                found.append({"kind": "call", "name": name, "role": role})
            elif bodies is None and GUARD_CALLEE.search(name):
                found.append({"kind": "call", "name": name, "role": role_for(name)})
    return found


def extract(build_info_dir: Path) -> list[dict]:
    rows: list[dict] = []
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
    from hacvsp import solast  # noqa: E402
    from hacvsp.evidence import EvidenceError  # noqa: E402
    try:
        build_infos = solast.load_build_info_dir(build_info_dir)
    except EvidenceError as exc:
        # Skipping a file would leave contracts out of the matrix without a word.
        raise ValueError(str(exc)) from exc
    listed: set = set()
    for _, data in build_infos:
        output = data["output"]
        sources = [(payload.get("ast") or {}) for payload in output["sources"].values()]
        for src, payload in output["sources"].items():
            for node in (payload.get("ast") or {}).get("nodes", []):
                if node.get("nodeType") != "ContractDefinition":
                    continue
                # Protocol surface only: src/** excluding mocks. Interfaces and
                # libraries are not entry points, and neither are constructors.
                if contract_kind(node) in SKIP_KINDS:
                    continue
                if not src.startswith("src/") or "/mocks/" in src:
                    continue
                cname = node.get("name", "?")
                for fn in node.get("nodes", []):
                    # Two files can hold the same contract from one source.
                    if (src, cname, fn.get("name")) in listed:
                        continue
                    if fn.get("nodeType") != "FunctionDefinition":
                        continue
                    if fn.get("kind", "function") != "function" or not fn.get("name"):
                        continue
                    if fn.get("implemented", True) is False:
                        continue
                    if fn.get("visibility", "internal") not in ("public", "external"):
                        continue
                    params = [
                        (type_str(p.get("typeName")) or "?")
                        for p in (fn.get("parameters", {}) or {}).get("parameters", [])
                    ]
                    mods = modifier_names(fn)
                    guards = guards_of(fn, sources)
                    roles = sorted({g["role"] for g in guards}) or ["PUBLIC"]
                    listed.add((src, cname, fn.get("name")))
                    rows.append({
                        "contract": cname,
                        "source": src,
                        "function": fn.get("name", "?"),
                        "function_signature": f"{fn.get('name','?')}({','.join(params)})",
                        "param_types": params,
                        "allowed_roles": roles,
                        "state_changing": fn.get("stateMutability", "nonpayable") not in ("view", "pure"),
                        "is_pausable": any(re.search(r"pause|whennotpaused", m, re.I) for m in mods),
                        "timelock_delay_seconds": None
                        if "TIMELOCK" not in " ".join(roles) else "GETTER-INTROSPECT",
                        "modifiers": mods,
                        "guards": guards,
                        "uses_tx_origin": any(g.get("via") == "origin" for g in guards),
                    })
    return rows


def to_markdown(rows: list[dict]) -> str:
    lines = [
        "# ACCESS CONTROL MATRIX (generated by Stage 8)",
        "",
        "| Contract | Function | Signature | Allowed Roles | Pausable | Timelock | State-changing |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['contract']} | {r['function']} | `{r['function_signature']}` "
            f"| {', '.join(r['allowed_roles'])} | {r['is_pausable']} "
            f"| {r['timelock_delay_seconds'] or '-'} | {r['state_changing']} |"
        )
    lines += [
        "",
        "_PUBLIC + state_changing=true rows demand explicit expert ratification at Stage 13._",
    ]
    return "\n".join(lines) + "\n"


def row_test_name(contract: str, function: str) -> str:
    """The one name a row's test has, wherever the test lives. An overloaded
    function's rows share a name: parameter types are not part of it."""
    return f"test_matrix_{contract}_{function}".replace("[", "_").replace("]", "")


def zero_arg(t: str) -> str | None:
    t = t.strip()
    if t in ZERO_VALUES:
        return ZERO_VALUES[t]
    if re.match(r"^u?int\d*$", t):
        return "0"
    if re.match(r"^bytes\d+$", t):
        return '""'
    if t.endswith("]"):
        return None  # arrays: manual row
    return None  # structs/enums/contracts: manual row


def build_compiler(build_info_dir: Path) -> str:
    """The one compiler the sealed build-info names. The harness is written for the compiler
    the client's build used, so that it compiles in the client's project: with several
    compilers carried, one written for another does not."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
    from hacvsp import solast  # noqa: E402
    from hacvsp.evidence import EvidenceError  # noqa: E402
    try:
        build_infos = solast.load_build_info_dir(build_info_dir)
    except EvidenceError as exc:
        raise ValueError(str(exc)) from exc
    found = sorted({data["solcVersion"].strip() for _, data in build_infos
                    if isinstance(data.get("solcVersion"), str) and data["solcVersion"].strip()})
    if len(found) != 1:
        raise ValueError(f"the sealed build-info names {len(found)} compiler(s) "
                         f"({', '.join(found) or 'none'}), and the harness is written for "
                         "the one the client's build used")
    return found[0]


def harness_pragma(compiler: str) -> str:
    """The pragma of a harness written for `compiler`: at least that compiler, and below the
    next minor line. 0.8.38 and 0.8.39 give <0.9.0; 0.9.0 gives <0.10.0."""
    major, minor, _ = compiler.split(".")
    return f"pragma solidity >={compiler} <{major}.{int(minor) + 1}.0;"


def generate_harness(rows: list[dict], target_contract: str | None,
                     compiler: str | None = None) -> str:
    """Foundry harness: unprivileged caller must revert on every non-PUBLIC row, written for
    `compiler`, the one the client's build used; with none given, the pin's default."""
    if compiler is None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
        from hacvsp import spec  # noqa: E402
        compiler = spec.compilers()[0]["version"]
    automated, manual = [], []
    for r in rows:
        if not r["state_changing"]:
            continue
        args = [zero_arg(t) for t in r["param_types"]]
        fn_name = row_test_name(r["contract"], r["function"])
        if all(a is not None for a in args):
            automated.append((fn_name, r, args))
        else:
            manual.append((fn_name, r))
    # The name of what the operator has not wired yet. An unwired harness fails
    # to compile on this unknown type, by design.
    target = target_contract or "UNWIRED_TARGET_CONTRACT"
    out = [
        "// SPDX-License-Identifier: MIT",
        harness_pragma(compiler),
        "",
        "import {Test} from \"forge-std/Test.sol\";",
        f"import {{{target}}} from \"src/...\"; // OPERATOR: wire import + setUp target",
        "",
        "contract GeneratedAccessMatrix is Test {",
        f"    {target} target;",
        "    address constant UNPRIV = address(0xBEEF); // non-privileged actor",
        "",
        "    function setUp() public virtual {",
        "        // OPERATOR: deploy/attach target here",
        "        vm.label(UNPRIV, \"unprivileged\");",
        "    }",
        "",
    ]
    for fn_name, r, args in automated:
        expect = "PUBLIC" in " ".join(r["allowed_roles"])
        call = f"target.{r['function']}({', '.join(args)})"
        if expect:
            out += [
                f"    /// matrix: {r['contract']}.{r['function_signature']} "
                f"roles={','.join(r['allowed_roles'])} (PUBLIC, informational)",
                f"    function {fn_name}() public {{",
                f"        vm.prank(UNPRIV);",
                f"        try {call} {{}} catch (bytes memory) {{}}",
                "    }",
                "",
            ]
        else:
            out += [
                f"    /// matrix: {r['contract']}.{r['function_signature']} "
                f"roles={','.join(r['allowed_roles'])}: MUST revert for UNPRIV",
                f"    function {fn_name}() public {{",
                f"        vm.prank(UNPRIV);",
                f"        vm.expectRevert();",
                f"        {call};",
                "    }",
                "",
            ]
    if manual:
        out += [
            "    // ------------------------------------------------------------------",
            "    // MANUAL ROWS (complex arg types): implement in ManualAccessMatrix.t.sol:",
            "    // each must assert revert for UNPRIV or document PUBLIC intent.",
        ]
        for fn_name, r in manual:
            out.append(f"    //   {fn_name}: {r['function_signature']} roles={','.join(r['allowed_roles'])}")
    out += ["}", ""]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build-info", type=Path, required=True)
    ap.add_argument("--out-json", type=Path, required=True)
    ap.add_argument("--out-md", type=Path, required=True)
    ap.add_argument("--harness", type=Path, default=None)
    ap.add_argument("--target-contract", default=None)
    args = ap.parse_args(argv)

    rows = extract(args.build_info)
    matrix = {
        "schema": ["contract", "function_signature", "allowed_roles",
                   "is_pausable", "timelock_delay_seconds"],
        "rows": rows,
        "summary": {
            "contracts": len({r["contract"] for r in rows}),
            "entry_points": len(rows),
            "state_changing": sum(1 for r in rows if r["state_changing"]),
            "public_state_changing": sum(
                1 for r in rows if r["state_changing"] and "PUBLIC" in r["allowed_roles"]),
        },
    }
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(matrix, indent=2) + "\n")
    args.out_md.write_text(to_markdown(rows))
    if args.harness:
        compiler = build_compiler(args.build_info)
        args.harness.parent.mkdir(parents=True, exist_ok=True)
        args.harness.write_text(generate_harness(rows, args.target_contract, compiler))
    print(f"[access-matrix] {len(rows)} entry points across "
          f"{matrix['summary']['contracts']} contracts; "
          f"{matrix['summary']['public_state_changing']} PUBLIC state-changing rows")
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
