#!/usr/bin/env bash
# Stage 9: mutation testing (RELEASE tier, long-running, detachable)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 09

cd "$TARGET" || fail "target/ missing"

LIMIT="${HACVSP_MUTATION_LIMIT:-0}"
WORK="$ENG/artifacts/mutation-workspace"
mkdir -p "$WORK"

TMP_OUT="$(mktemp -d /tmp/hacvsp-s09.XXXXXX)" || fail "could not create scratch build dir"

note "baseline build (build-info sealed for core contract mapping)"
run_tool forge-build forge build --build-info --force --out "$TMP_OUT/out" --cache-path "$TMP_OUT/cache" \
  || { rm -rf "$TMP_OUT"; fail "baseline forge build failed"; }
mkdir -p "$ART/out/build-info"
cp "$TMP_OUT"/out/build-info/*.json "$ART/out/build-info/" 2>/dev/null \
  || { rm -rf "$TMP_OUT"; fail "no build-info JSON produced"; }
rm -rf "$TMP_OUT"

note "baseline test run (unmutated harness must pass)"
run_tool forge-baseline bash -c 'forge test --no-match-path "test/invariant/*" --json > "$1" 2> "$2"' \
  _ "$ART/baseline-results.ndjson" "$ART/baseline-stderr.txt" \
  || fail "baseline test suite failed; mutation run aborted"

# --- Generate mutants per file via gambit CLI (rotating previous dir by timestamp).
# Only remappings whose target is in the checkout are passed: gambit 1.0.6 stops
# on a missing target, and remappings.txt often names optional libraries.
note "generating mutants (gambit mutate, per-file CLI)"
TARGET_REAL="$(readlink -f "$TARGET")"
REMAPS_CLI=()
while IFS= read -r rm_line; do
  [ -n "$rm_line" ] && REMAPS_CLI+=(--solc_remappings "$rm_line")
done < <(remappings_for "$TARGET/remappings.txt")

rotate_dir "$WORK/mutants"
rotate_dir "$WORK/per-file"
mkdir -p "$WORK/per-file" "$WORK/mutants"

i=0
: > "$WORK/mutants/mutants.log"
for f in $(cd "$TARGET" && find src -name '*.sol' | grep -v '/mocks/' | sort); do
  i=$((i + 1))
  out="$WORK/per-file/$i"
  if ! (cd "$TARGET_REAL" && run_tool_tolerate "gambit-${i}" "per-file mutation generation" \
          gambit mutate --filename "$f" --outdir "$out" "${REMAPS_CLI[@]}" > "$WORK/gambit-$i.txt" 2>&1); then
    note "gambit failed on $f (see $WORK/gambit-$i.txt)"
    continue
  fi
  python3 -B - "$out" "$WORK/mutants" <<'MERGE'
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
        fh.write(r.replace(old_id, str(mid), 1) + "\n")
        mdir = src / "mutants" / old_id
        if mdir.is_dir():
            shutil.copytree(mdir, dst / str(mid), dirs_exist_ok=True)
MERGE
  note "mutated $f"
done

LOG_FILE="$WORK/mutants/mutants.log"
TOTAL="$(grep -c . "$LOG_FILE" || true)"
[ "$TOTAL" -gt 0 ] || fail "gambit produced zero mutants"
note "mutants generated: $TOTAL (limit: $LIMIT)"

# --- Run forge against each mutant, recording raw facts for stage_09 gate
PYTHONPATH="$PIPELINE/lib${PYTHONPATH:+:$PYTHONPATH}" python3 -B - \
  "$LOG_FILE" "$WORK" "$ART" "$TARGET" "$LIMIT" <<'PY' || fail "mutation loop failed"
import json, pathlib, shutil, subprocess, sys
from hacvsp import forge as forge_mod
from hacvsp.gates.stage_09 import stable_id

mlog, work, art, target, limit = (
    pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]),
    pathlib.Path(sys.argv[4]), int(sys.argv[5]),
)
rows = []
for line in mlog.read_text().splitlines():
    parts = line.split(",", 5)
    if len(parts) >= 6 and parts[0].isdigit():
        rows.append({
            "mid": parts[0], "op": parts[1], "file": parts[2],
            "loc": parts[3], "from": parts[4], "to": parts[5],
        })

with open(art / "mutants.ndjson", "w") as mf:
    for r in rows:
        mf.write(json.dumps({k: r[k] for k in ("op", "file", "loc", "from", "to")}, sort_keys=True) + "\n")

run_rows = rows[:limit] if limit > 0 else rows
results_path = art / "mutant-results.ndjson"
results_path.write_text("")

for r in run_rows:
    mut_dir = work / "mutants" / r["mid"]
    applied = []
    try:
        if mut_dir.is_dir():
            for f in mut_dir.rglob("*.sol"):
                rel = f.relative_to(mut_dir)
                orig = target / rel
                if orig.exists():
                    backup = work / "backups" / rel
                    backup.parent.mkdir(parents=True, exist_ok=True)
                    if not backup.exists():
                        shutil.copy2(orig, backup)
                    shutil.copy2(f, orig)
                    applied.append((orig, backup))
        if not applied:
            rec = {
                **{k: r[k] for k in ("op", "file", "loc", "from", "to")},
                "id": stable_id(r), "passed": 0, "failing": [], "exit": 1,
                "timed_out": False, "error_kind": "apply",
            }
        else:
            try:
                res = subprocess.run(
                    ["forge", "test", "--no-match-path", "test/invariant/*", "--json"],
                    cwd=target, capture_output=True, text=True, timeout=900)
                timed_out, rc, stdout, stderr = False, res.returncode, res.stdout, res.stderr
            except subprocess.TimeoutExpired:
                timed_out, rc, stdout, stderr = True, None, "", ""
            if timed_out:
                rec = {
                    **{k: r[k] for k in ("op", "file", "loc", "from", "to")},
                    "id": stable_id(r), "passed": 0, "failing": [], "exit": None,
                    "timed_out": True, "error_kind": "",
                }
            else:
                passed, failing, error_kind = 0, [], ""
                try:
                    parsed = forge_mod.parse_results(stdout)
                    for item in parsed:
                        if item["status"] == "Success":
                            passed += 1
                        elif item["status"] == "Failure":
                            failing.append(item["full_name"])
                except Exception:
                    if rc != 0:
                        error_kind = "compile"
                rec = {
                    **{k: r[k] for k in ("op", "file", "loc", "from", "to")},
                    "id": stable_id(r), "passed": passed, "failing": sorted(failing),
                    "exit": rc, "timed_out": False, "error_kind": error_kind,
                }
        with open(results_path, "a") as rf:
            rf.write(json.dumps(rec, sort_keys=True) + "\n")
    finally:
        for orig, backup in applied:
            shutil.copy2(backup, orig)

# Informational bundle summary (Stage 9 gate classifies directly from mutant-results.ndjson)
recs = [json.loads(ln) for ln in results_path.read_text().splitlines() if ln.strip()]
killed = sum(1 for x in recs if x["failing"] and x["exit"] not in (0, None))
survived = sum(1 for x in recs if not x["failing"] and x["exit"] == 0 and not x["timed_out"])
attempted = killed + survived
(art / "mutation-report.json").write_text(json.dumps({
    "total": len(rows), "killed": killed, "survived": survived,
    "kill_rate_pct": round(100.0 * killed / attempted, 2) if attempted else 0.0,
    "survivors": [x for x in recs if not x["failing"] and x["exit"] == 0 and not x["timed_out"]],
}, indent=2) + "\n")
PY

note "stage 9 run artifacts written to $ART"
exit 0
