"""SPEC.json ground truth: loading, stage tables, and gate derivation.

The spec audits the pipeline: `hacvsp verify` re-derives everything from
SPEC.json and fails closed if the implementation drifts from the spec.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_PATH = REPO_ROOT / "SPEC.json"
STAGES_DIR = REPO_ROOT / "stages"
GATES_DIR = REPO_ROOT / "lib" / "hacvsp" / "gates"

_CACHE: dict | None = None


def load_spec() -> dict:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(SPEC_PATH.read_text())
    return _CACHE


def stages() -> list[dict]:
    return sorted(load_spec()["stages"], key=lambda s: s["order"])


def stage_by_order(n: int) -> dict:
    for s in stages():
        if s["order"] == n:
            return s
    raise KeyError(f"stage {n} not in SPEC.json")


def stage_dir(n: int) -> Path:
    matches = sorted(STAGES_DIR.glob(f"{n:02d}-*"))
    if not matches:
        raise FileNotFoundError(f"stages/{n:02d}-* not found")
    return matches[0]


def cadence_stages(cadence: str) -> list[int]:
    return list(load_spec()["cadences"][cadence])


def spec_artifacts(stage: dict) -> list[str]:
    reqs = stage.get("requirements", {})
    return list(reqs.get("artifacts_output", []))


def derive_gates() -> list[dict]:
    """Machine-checkable gate matrix derived from the spec."""
    out = []
    for s in stages():
        gate = s.get("gate", {})
        out.append(
            {
                "order": s["order"],
                "stage": s["stage"],
                "cadence": s["cadence"],
                "decision": gate.get("decision"),
                "criteria": gate.get("criteria"),
                "artifacts_expected": spec_artifacts(s),
            }
        )
    return out


# Map: spec pinned tool name -> pins.env variable that must be frozen.
TOOL_PIN_VARS = {
    "solc": ["SOLC_VERSION", "SOLC_VERSIONS"],
    "z3": ["Z3_VERSION", "Z3_SHA256"],
    "foundry": ["FOUNDRY_VERSION"],
    "slither": ["SLITHER_VERSION"],
    "crytic_compile": ["CRYTIC_COMPILE_VERSION"],
    "node": ["NODE_VERSION", "NODE_SHA256"],
    "solhint": ["SOLHINT_VERSION"],
    "echidna": ["ECHIDNA_VERSION", "ECHIDNA_SHA256"],
    "medusa": ["MEDUSA_VERSION", "MEDUSA_SHA256"],
    "mythril": ["MYTHRIL_VERSION"],
    "hevm": ["HEVM_VERSION", "HEVM_SHA256"],
    "kontrol": ["BASE_KONTROL_TAG", "BASE_KONTROL_DIGEST"],
    "gambit": ["GAMBIT_VERSION"],
    "cosign": ["COSIGN_VERSION", "COSIGN_SHA256"],
    "syft": ["SYFT_VERSION", "SYFT_SHA256"],
    "trivy": ["TRIVY_VERSION", "TRIVY_SHA256"],
    # aiwrangler_mcp runs as an MCP server driven by the agent, so it has no docker pin.
}


def load_pins() -> dict[str, str]:
    pins: dict[str, str] = {}
    pins_path = REPO_ROOT / "docker" / "pins.env"
    for line in pins_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        pins[k] = v
    return pins


_RELEASE = re.compile(r"^\d+\.\d+\.\d+$")
_BUILD = re.compile(r"^commit\.[0-9a-f]{8}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _compiler_var(version: str, field: str) -> str:
    return f"SOLC_{version.replace('.', '_')}_{field}"


def compilers(pins: dict[str, str] | None = None) -> list[dict[str, str]]:
    """The compilers the tools image carries, as docker/pins.env names them: for each its
    version, its build and the sha256 of its binary, the default first.

    The owner ruled on 2026-12-14 that the pins are the one place that says so. The list
    at binaries.soliditylang.org holds pre-releases beside releases of the same version
    string (captured 2026-12-15: its first entry named 0.9.0 is 0.9.0-pre.1), so a version
    here is three numbers and nothing more. Anything less than a whole table is refused
    with the name of the line, and every reader of the pin comes through here."""
    pins = load_pins() if pins is None else pins
    listed = (pins.get("SOLC_VERSIONS") or "").replace('"', "").split()
    if not listed:
        raise ValueError("SOLC_VERSIONS lists no compiler")
    out: list[dict[str, str]] = []
    for version in listed:
        if not _RELEASE.match(version):
            raise ValueError(f"SOLC_VERSIONS names {version!r}: a pin names a release, "
                             "which is three numbers")
        if any(c["version"] == version for c in out):
            raise ValueError(f"SOLC_VERSIONS lists {version} twice")
        entry = {"version": version}
        for field, pattern in (("COMMIT", _BUILD), ("SHA256", _SHA256)):
            var = _compiler_var(version, field)
            value = (pins.get(var) or "").strip()
            if not value:
                raise ValueError(f"{var} is missing, and SOLC_VERSIONS lists {version}")
            if not pattern.match(value):
                raise ValueError(f"{var} is {value!r}, which is not a {field.lower()}")
            entry[field.lower()] = value
        out.append(entry)
    default = pins.get("SOLC_VERSION")
    if default != out[0]["version"]:
        raise ValueError(f"SOLC_VERSION is {default!r}, and SOLC_VERSIONS lists "
                         f"{out[0]['version']} first")
    return out


def solc_path(version: str) -> str:
    """Where the tools image carries a compiler for forge, as docker/hacvsp-tools.Dockerfile
    installs each: the binary anything that names a compiler runs, the SMTChecker among
    them, so that a client is analysed by the compiler its build used."""
    return f"/root/.svm/{version}/solc-{version}"


def stage_slug(n: int) -> str:
    """e.g. 1 -> '01-dependency-hygiene' (the directory name)."""
    d = stage_dir(n)
    return d.name


AIWRANGLER_PACKAGE = "@kodr/aiwrangler"


def aiwrangler_installed_version() -> str | None:
    """The version of the installed AiWrangler package, read from its manifest. None
    when no `aiwrangler` command is on the PATH, or no manifest up its tree names the
    package.

    The gate has no --version command (0.1.6), and the pipeline runs none of it: the
    agent does, over MCP. What is installed is what the agent gets, so that is what
    is read."""
    exe = shutil.which("aiwrangler")
    if not exe:
        return None
    folder = Path(os.path.realpath(exe)).parent
    for at in (folder, *folder.parents):
        manifest = at / "package.json"
        if not manifest.is_file():
            continue
        try:
            named = json.loads(manifest.read_text())
        except ValueError:
            continue
        if named.get("name") == AIWRANGLER_PACKAGE:
            return str(named.get("version") or "") or None
    return None


def names_version(named: str, value: str) -> bool:
    """Whether SPEC's text for a tool names the version the pins give it, as a whole
    version: 0.8.38 names 0.8.38 and v0.8.38, and does not name 0.8.3."""
    for form in (value, value.lstrip("v"), "v" + value.lstrip("v")):
        if form and re.search(rf"(?<![\w.]){re.escape(form)}(?![\w.])", named):
            return True
    return False


def verify_concordance(not_checked: list[str] | None = None) -> list[str]:
    """Cross-check implementation against SPEC.json. Returns the failure list. What this
    machine cannot check (the installed AiWrangler, where none is installed) is put into
    `not_checked` when one is given, and is no failure."""
    failures: list[str] = []
    spec = load_spec()

    if spec.get("version") != SPEC_VERSION_MARKER():
        failures.append(f"SPEC.json version {spec.get('version')!r} unexpected")

    compose = (REPO_ROOT / "docker" / "compose.yaml").read_text()
    all_orders = [s["order"] for s in stages()]

    for s in stages():
        n = s["order"]
        try:
            d = stage_dir(n)
        except FileNotFoundError:
            failures.append(f"stage {n}: missing directory stages/{n:02d}-*")
            continue
        for fname in ("run.sh", "gate.py", "RUNBOOK.md"):
            if not (d / fname).exists():
                failures.append(f"stage {n}: missing {d.name}/{fname}")
        if f"stage-{n:02d}" not in compose:
            failures.append(f"stage {n}: no stage-{n:02d} service in docker/compose.yaml")
        gate_src = (d / "gate.py").read_text() if (d / "gate.py").exists() else ""
        run_src = (d / "run.sh").read_text() if (d / "run.sh").exists() else ""
        module = GATES_DIR / f"stage_{n:02d}.py"
        module_src = module.read_text() if module.is_file() else ""
        sources = gate_src + "\n" + run_src + "\n" + module_src
        for art in spec_artifacts(s):
            if "*" in art:
                # glob artifacts are produced by the runner; concordance means
                # the stage references the glob's directory (e.g. out/build-info)
                token = art.rsplit("/", 1)[0]
            else:
                token = art.split("/", 1)[-1] if "/" in art else art
            if token not in sources:
                failures.append(
                    f"stage {n}: spec artifact '{art}' not referenced by gate.py/run.sh"
                )

    for cadence, orders in spec["cadences"].items():
        for n in orders:
            if n not in all_orders:
                failures.append(f"cadence {cadence}: stage {n} missing from stages list")

    pins = load_pins()
    pinned = spec["toolchain_environment"]["pinned_tool_versions"]
    for tool, varnames in TOOL_PIN_VARS.items():
        if tool not in pinned:
            failures.append(f"pinned tool {tool!r} missing from SPEC.json")
            continue
        for var in varnames:
            if var not in pins:
                failures.append(f"pins.env missing {var} (tool {tool})")

    for tool, varnames in TOOL_PIN_VARS.items():
        named = pinned.get(tool)
        if not isinstance(named, str):
            continue
        for var in varnames:
            value = pins.get(var)
            if value and (var.endswith("_VERSION") or var == "BASE_KONTROL_TAG") \
                    and not names_version(named, value):
                failures.append(f"pinned_tool_versions.{tool} says {named!r}, and "
                                f"docker/pins.env names {value!r} in {var}")

    # The compilers the tools image carries are the pin's list, and SPEC's list is that
    # list, in its order: the two cannot drift apart in either direction.
    try:
        carried = [comp["version"] for comp in compilers(pins)]
    except ValueError as exc:
        failures.append(f"docker/pins.env does not name the compilers the tools image "
                        f"carries whole: {exc}")
    else:
        named = pinned.get("solc")
        if not isinstance(named, list):
            failures.append(f"pinned_tool_versions.solc is {named!r}: the compilers the tools "
                            "image carries are named by a list, the pin's order")
        elif [str(v) for v in named] != carried:
            failures.append(f"pinned_tool_versions.solc says {named}, and docker/pins.env carries "
                            f"{carried} in SOLC_VERSIONS: both lists are the same, in the pin's order")

    if "aiwrangler_mcp" not in pinned:
        failures.append("SPEC.json must list aiwrangler_mcp (MCP server, not CLI)")
    gate = pinned.get("aiwrangler_mcp")
    named = gate.get("version") if isinstance(gate, dict) else None
    installed = aiwrangler_installed_version()
    if installed is None:
        # Not a wrong version: none can be read here. Said, not failed: no stage gate
        # reads it, and until 2026-12-18 `make verify` was unusable on a machine without
        # the gate. A caller that passes no list does not hear it.
        if not_checked is not None:
            not_checked.append(f"aiwrangler_mcp {named!r}: no `aiwrangler` on the PATH that leads "
                               f"to its package.json, so its version was not compared")
    elif installed != named:
        failures.append(f"pinned_tool_versions.aiwrangler_mcp.version says {named!r}, and the "
                        f"installed {AIWRANGLER_PACKAGE} is {installed!r}")

    # Build-args concordance: every Dockerfile ARG must be fed by compose.
    for dockerfile, service in (
        ("docker/hacvsp-tools.Dockerfile", "tools"),
        ("docker/kontrol.Dockerfile", "kontrol"),
    ):
        df_path = REPO_ROOT / dockerfile
        if not df_path.exists():
            failures.append(f"missing {dockerfile}")
            continue
        import re as _re
        args = _re.findall(r"^ARG (\w+)=", df_path.read_text(), _re.M)
        compose_src = compose
        for arg in args:
            # Arg must be passed with a pins.env-interpolated value. Most args
            # self-reference (${ARG}); *_BASE args compose image@digest from
            # several pins, so require the key plus any ${VAR} interpolation.
            m = _re.search(rf"^\s+{arg}: (\S+)$", compose_src, _re.M)
            if not m or "${" not in m.group(1):
                failures.append(
                    f"{service} build does not pass ARG {arg} "
                    f"(defined in {dockerfile}); the pin would silently default"
                )

    return failures


def SPEC_VERSION_MARKER() -> str:
    return "v0.2.0"
