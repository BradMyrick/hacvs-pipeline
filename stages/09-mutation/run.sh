#!/usr/bin/env bash
# Stage 9: mutation testing (RELEASE tier, long-running, detachable)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 09 copy

cd "$WORK" || fail "work copy missing"

LIMIT="${HACVSP_MUTATION_LIMIT:-0}"
# The mutant workspace lives in this run's scratch directory, outside the copy:
# forge compiles the copy, and the workspace holds a mutant copy of every source.
# Mutants are applied to the copy only: the client's checkout is mounted
# read-only and could not take them.
MWORK="$SCRATCH/mutation-workspace"
mkdir -p "$MWORK"

note "baseline build (build-info sealed for core contract mapping)"
run_tool forge-build forge build --build-info --force || fail "baseline forge build failed"
mkdir -p "$ART/out/build-info"
cp "$WORK"/out/build-info/*.json "$ART/out/build-info/" 2>/dev/null || fail "no build-info JSON produced"

note "baseline test run (unmutated harness must pass)"
run_tool forge-baseline bash -c 'forge test --no-match-path "test/invariant/*" --json > "$1" 2> "$2"' \
  _ "$ART/baseline-results.ndjson" "$ART/baseline-stderr.txt" \
  || fail "baseline test suite failed; mutation run aborted"

# --- Generate mutants per file via gambit CLI.
# Only remappings whose target is in the copy are passed: gambit 1.0.6 stops on
# a missing target, and remappings.txt often names optional libraries.
note "generating mutants (gambit mutate, per-file CLI)"
WORK_REAL="$(readlink -f "$WORK")"
REMAPS_CLI=()
while IFS= read -r rm_line; do
  [ -n "$rm_line" ] && REMAPS_CLI+=(--solc_remappings "$rm_line")
done < <(remappings_for "$WORK/remappings.txt")
mkdir -p "$MWORK/per-file" "$MWORK/mutants"

i=0
: > "$MWORK/mutants/mutants.log"
for f in $(find src -name '*.sol' | grep -v '/mocks/' | sort); do
  i=$((i + 1))
  out="$MWORK/per-file/$i"
  if ! (cd "$WORK_REAL" && run_tool_tolerate "gambit-${i}" "per-file mutation generation" \
          gambit mutate --filename "$f" --outdir "$out" "${REMAPS_CLI[@]}" > "$MWORK/gambit-$i.txt" 2>&1); then
    note "gambit failed on $f (see $MWORK/gambit-$i.txt)"
    continue
  fi
  # merge: renumber ids by offset, copy mutant directories, append log rows
  python3 -B - "$out" "$MWORK/mutants" <<'MERGE'
import pathlib, shutil, sys
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
log = src / "mutants.log"
if not log.exists():
    raise SystemExit(0)
rows = [l for l in log.read_text().splitlines() if l.strip()]
dst_log = dst / "mutants.log"
existing = [l for l in dst_log.read_text().splitlines() if l.strip()] if dst_log.exists() else []
offset = max((int(r.split(",", 1)[0]) for r in existing if r.split(",", 1)[0].isdigit()), default=0)
with open(dst_log, "a") as fh:
    for r in rows:
        old_id = r.split(",", 1)[0]
        mid = int(old_id) + offset
        fh.write(f"{mid}{r[len(old_id):]}\n")
        mdir = src / "mutants" / old_id
        if mdir.is_dir():
            shutil.copytree(mdir, dst / str(mid), dirs_exist_ok=True)
MERGE
  note "mutated $f"
done

LOG_FILE="$MWORK/mutants/mutants.log"
TOTAL="$(grep -c . "$LOG_FILE" || true)"
[ "$TOTAL" -gt 0 ] || fail "gambit produced zero mutants"
note "mutants generated: $TOTAL (limit: $LIMIT)"

# --- Run forge against each mutant in the copy, recording what forge reported.
# The Stage 9 gate classes each mutant from those facts and decides nothing here.
PYTHONPATH="$PIPELINE/lib${PYTHONPATH:+:$PYTHONPATH}" python3 -B - \
  "$LOG_FILE" "$MWORK" "$ART" "$WORK" "$LIMIT" <<'PY' || fail "mutation loop failed"
import json, pathlib, subprocess, sys
from hacvsp import evidence as ev, forge as forge_mod
from hacvsp.gates.stage_09 import stable_id

mlog, work, art, target, limit = (
    pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]),
    pathlib.Path(sys.argv[4]), int(sys.argv[5]),
)
rows = []
for line in mlog.read_text().splitlines():
    parts = line.split(",", 5)
    if len(parts) >= 6 and parts[0].isdigit():
        rows.append({"mid": parts[0], "op": parts[1], "file": parts[2],
                     "loc": parts[3], "from": parts[4], "to": parts[5]})

with open(art / "mutants.ndjson", "w") as mf:
    for r in rows:
        mf.write(json.dumps({k: r[k] for k in ("op", "file", "loc", "from", "to")}, sort_keys=True) + "\n")
run_rows = rows[:limit] if limit > 0 else rows
results_path = art / "mutant-results.ndjson"
results_path.write_text("")


def record(r, passed, failing, exit_code, timed_out, error_kind):
    return {**{k: r[k] for k in ("op", "file", "loc", "from", "to")},
            "id": stable_id(r), "passed": passed, "failing": failing,
            "exit": exit_code, "timed_out": timed_out, "error_kind": error_kind}


def what_forge_said(stdout):
    """How many tests passed, and `file:Contract.test` of each one that did not."""
    passed, failing = 0, []
    for t in forge_mod.parse_results(stdout, "forge test --json on a mutant"):
        if t["status"] == forge_mod.SUCCESS:
            passed += 1
        elif t["status"] != forge_mod.SKIPPED:
            failing.append(f"{t['file']}:{t['contract']}.{t['test']}")
    return passed, sorted(failing)


for r in run_rows:
    mut_dir = work / "mutants" / r["mid"]
    # Every file that will be replaced, with its bytes as they are, read before
    # anything is written. The 2026-12-14 run on the old loop left a mutant
    # applied in a checkout: the restore list was written after the copy raised.
    replacements = []
    if mut_dir.is_dir():
        for f in sorted(mut_dir.rglob("*.sol")):
            orig = target / f.relative_to(mut_dir)
            if orig.is_file():
                replacements.append((orig, f, orig.read_bytes()))
    if not replacements:
        rec = record(r, 0, [], 1, False, "apply")
    else:
        try:
            for orig, f, _ in replacements:
                orig.write_bytes(f.read_bytes())
            try:
                res = subprocess.run(
                    ["forge", "test", "--no-match-path", "test/invariant/*", "--json"],
                    cwd=target, capture_output=True, text=True, timeout=900)
                timed_out, code, out = False, res.returncode, res.stdout
            except subprocess.TimeoutExpired:
                timed_out, code, out = True, None, ""
            if timed_out:
                rec = record(r, 0, [], None, True, "")
            else:
                try:
                    passed, failing = what_forge_said(out)
                except ev.EvidenceError:
                    passed, failing = 0, []
                if code not in (None, 0) and not passed and not failing:
                    # forge ran no test and exited non-zero: the mutant does not compile.
                    rec = record(r, 0, [], code, False, "compile")
                else:
                    rec = record(r, passed, failing, code, False, "")
        finally:
            for orig, _, original in replacements:
                orig.write_bytes(original)
        if any(orig.read_bytes() != original for orig, _, original in replacements):
            raise RuntimeError(f"mutant {r['mid']} is still applied in the work copy after its run")
    with open(results_path, "a") as rf:
        rf.write(json.dumps(rec, sort_keys=True) + "\n")

# An informational summary for the bundle. The gate classes the mutants itself.
recs = [json.loads(ln) for ln in results_path.read_text().splitlines() if ln.strip()]
killed = sum(1 for x in recs if x["failing"] and x["exit"] not in (0, None))
survived = sum(1 for x in recs if not x["failing"] and x["exit"] == 0 and not x["timed_out"])
attempted = killed + survived
(art / "mutation-report.json").write_text(json.dumps({
    "total": len(rows), "killed": killed, "survived": survived,
    "kill_rate_pct": round(100.0 * killed / attempted, 2) if attempted else 0.0,
    "survivors": [x for x in recs if not x["failing"] and x["exit"] == 0 and not x["timed_out"]],
}, indent=2) + "\n")
print(f"[mutation] kill_rate={round(100.0 * killed / attempted, 2) if attempted else 0.0}% "
      f"killed={killed} survived={survived} of {len(recs)} run")
PY

note "stage 9 run artifacts written to $ART"
exit 0
