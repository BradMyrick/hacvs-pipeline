#!/usr/bin/env bash
# Stage 11: symbolic execution and bounded model checking (RELEASE tier)
# Runs per-file solc SMTChecker, hevm over test_Proof*, and per-file Mythril.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 11 copy

cd "$WORK" || fail "work copy missing"

# hevm reads the artifacts from out/ at the project root and ignores FOUNDRY_PROFILE
# (captured 2026-12-14). So the build goes to the copy's out/, with the AST hevm
# needs, and a repository that sends its artifacts elsewhere is refused by name.
OUT_DIR="$(forge config --json 2>/dev/null | python3 -B -c 'import json,sys; print(json.load(sys.stdin).get("out", ""))' || true)"
[ "$OUT_DIR" = "out" ] || fail "foundry.toml sets out = '${OUT_DIR}': hevm reads out/ at the project root, so this repository's artifacts cannot be read"

note "building build-info with AST"
# forge 1.9.0's dynamic test linking (on by default) rewrites a test's `new X()` into a
# call to vm.deployCode through a generated helper contract, and hevm 0.58.0 does not know
# that cheat code: a proof that holds then fails with "all branches reverted" (captured
# 2026-12-15). So this stage's build has the linking off, and hevm sees the proof's own
# `new`. The command is one array: written to the artifacts from it, and run from it.
FORGE_BUILD=(env FOUNDRY_DYNAMIC_TEST_LINKING=false forge build --build-info --ast --force)
python3 -B -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${FORGE_BUILD[@]}" > "$ART/forge-build-command.json"
run_tool forge-build "${FORGE_BUILD[@]}" || fail "forge build failed"
mkdir -p "$ART/out/build-info"
cp "$WORK"/out/build-info/*.json "$ART/out/build-info/" 2>/dev/null || fail "no build-info JSON produced"

# Confirm z3 solver is reachable and exits 0
run_tool z3 z3 --version > "$ART/z3-version.txt" 2>&1 || fail "z3 solver unavailable"

# Resolve protocol sources, SMTChecker target settings, and Mythril settings from the gate
PYTHONPATH="$PIPELINE/lib${PYTHONPATH:+:$PYTHONPATH}" python3 -B - \
  "$ENG" "$ART" "$WORK" "$TOOLS_LOG" <<'PY' || fail "stage 11 analysis orchestration failed"
import json, os, pathlib, subprocess, sys, time
from hacvsp import engagement as eng_mod, mythril as mythril_mod, solast, spec
from hacvsp.gates import stage_07, stage_11

eng_dir, art, target, tools_log = (
    pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]),
    pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]),
)

def log_tool(name: str, exit_code: int, seconds: float, stdout: str = "") -> None:
    # myth exits 1 when its report holds an issue. That is the finding, so it is
    # recorded as tolerated with the words the gate accepts; the gate reads the report.
    tolerated, reason = False, ""
    if name.startswith("mythril ") and exit_code == 1:
        try:
            tolerated = bool(mythril_mod.parse_report(stdout)["issues"])
        except ev.EvidenceError:
            tolerated = False
        reason = stage_11.MYTHRIL_ISSUES_EXIT if tolerated else ""
    rec = {"name": name, "exit": exit_code, "seconds": round(seconds, 3),
           "tolerated": tolerated, "reason": reason}
    with open(tools_log, "a") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")

app = eng_mod.load_meta(eng_dir).get("applicability") or {}
source_dirs = tuple(str(d).strip("/") for d in (app.get("source_dirs") or stage_07.DEFAULT_SOURCE_DIRS))
bi_files = []
for bi in sorted((art / "out" / "build-info").glob("*.json")):
    bi_files.append((bi.name, json.loads(bi.read_text())))

# The client's build names its compiler in every sealed build-info. Every analysis in this
# stage runs with that compiler, not with the pin's default: with several compilers carried,
# the default is another client's. The shared gate check (build.compiler) has the pin judge
# the version; here it is only read, and there has to be exactly one.
compilers = sorted({data["solcVersion"].strip() for _, data in bi_files
                    if isinstance(data.get("solcVersion"), str) and data["solcVersion"].strip()})
if len(compilers) != 1:
    sys.exit(f"the sealed build-info names {len(compilers)} compiler(s) "
             f"({', '.join(compilers) or 'none'}), and this stage analyses with the one the "
             "client's build used")
compiler = compilers[0]
solc_bin = spec.solc_path(compiler)
if not (os.path.isfile(solc_bin) and os.access(solc_bin, os.X_OK)):
    sys.exit(f"the tools image does not carry solc {compiler} at {solc_bin}, so the SMTChecker "
             "cannot run with the compiler the client's build used")

all_sources = sorted({solast.normalize(s) for _, data in bi_files for s in (data.get("output") or {}).get("sources", {})})
protocol_sources = [s for s in all_sources if stage_07._protocol(s, source_dirs)]

remappings = []
remaps_file = target / "remappings.txt"
if remaps_file.is_file():
    remappings = [ln.strip() for ln in remaps_file.read_text().splitlines()
                  if ln.strip() and not ln.strip().startswith("#")]

# --- 1. Per-file solc SMTChecker
smt_engine, smt_targets, smt_timeout_ms = stage_11.smt_target()
wall_limit = max(180, int(smt_timeout_ms / 1000) + 120)
for src in protocol_sources:
    src_path = target / src
    if not src_path.is_file():
        continue
    std_in = {
        "language": "Solidity",
        "sources": {src: {"content": src_path.read_text()}},
        "settings": {
            "remappings": remappings,
            "modelChecker": {
                "engine": smt_engine,
                "solvers": ["z3"],
                "targets": smt_targets,
                "timeout": smt_timeout_ms,
                "showUnproved": True,
                "showUnsupported": True,
            },
            "outputSelection": {"*": {"*": ["abi"]}},
        },
    }
    in_file = art / "smt" / f"{src}.in.json"
    out_file = art / "smt" / f"{src}.out.json"
    in_file.parent.mkdir(parents=True, exist_ok=True)
    in_file.write_text(json.dumps(std_in, indent=2) + "\n")
    t0 = time.monotonic()
    try:
        cmd = [solc_bin, "--standard-json", "--base-path", ".", "--allow-paths", str(target)]
        (art / "smt" / f"{src}.command.json").write_text(json.dumps(cmd) + "\n")
        res = subprocess.run(
            cmd, cwd=target, input=in_file.read_text(), capture_output=True, text=True, timeout=wall_limit)
        rc, stdout = res.returncode, res.stdout
    except subprocess.TimeoutExpired:
        rc, stdout = 124, ""
    log_tool(f"solc {src}", rc, time.monotonic() - t0)
    out_file.write_text(stdout)

# --- 2. hevm symbolic execution
hevm_cmd = list(stage_11.HEVM_ASKED)
(art / stage_11.HEVM_COMMAND).write_text(json.dumps(hevm_cmd) + "\n")
t0 = time.monotonic()
try:
    res = subprocess.run(hevm_cmd, cwd=target, capture_output=True, text=True, timeout=1800)
    rc, stdout = res.returncode, res.stdout
except subprocess.TimeoutExpired:
    rc, stdout = 124, ""
log_tool("hevm", rc, time.monotonic() - t0)
(art / stage_11.HEVM_REPORT).write_text(stdout)

# --- 3. Per-file Mythril
exec_to, solv_to, strategy = stage_11.mythril_target()
solc_json = art / "mythril" / "solc-remappings.json"
if remappings:
    solc_json.parent.mkdir(parents=True, exist_ok=True)
    solc_json.write_text(json.dumps({"remappings": remappings}, indent=2) + "\n")

for src in protocol_sources:
    cmd = ["myth", "analyze", src, "--solv", compiler, "-o", "json",
           "--execution-timeout", str(exec_to), "--solver-timeout", str(solv_to),
           "--strategy", strategy]
    if remappings:
        cmd += ["--solc-json", str(solc_json)]
    rep_file = art / "mythril" / f"{src}.json"
    cmd_file = art / "mythril" / f"{src}.command.json"
    rep_file.parent.mkdir(parents=True, exist_ok=True)
    cmd_file.write_text(json.dumps(cmd) + "\n")
    t0 = time.monotonic()
    try:
        res = subprocess.run(cmd, cwd=target, capture_output=True, text=True, timeout=exec_to + 120)
        rc, stdout = res.returncode, res.stdout
    except subprocess.TimeoutExpired:
        rc, stdout = 124, ""
    log_tool(f"mythril {src}", rc, time.monotonic() - t0, stdout)
    rep_file.write_text(stdout)

# Consolidated mythril-results.json for bundle publication (Stage 11 gate reads per-file mythril/<src>.json)
merged_issues = []
for src in protocol_sources:
    p = art / "mythril" / f"{src}.json"
    if p.is_file():
        try:
            merged_issues.extend((json.loads(p.read_text()).get("issues") or []))
        except ValueError:
            pass
(art / "mythril-results.json").write_text(json.dumps({"issues": merged_issues}, indent=2) + "\n")
PY

note "stage 11 run artifacts written to $ART"
exit 0
