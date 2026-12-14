#!/usr/bin/env bash
# Stage 8: access control and privilege matrix validation (RELEASE tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 08 copy

cd "$WORK" || fail "work copy missing"

note "building fresh build-info for access matrix extraction"
run_tool forge-build forge build --build-info --force || fail "forge build failed"

# The harness is the operator's: it is written once, wired by hand, and committed
# to the repository. When the repository has neither the harness nor its skeleton,
# the skeleton is written into this run's artifacts for the operator to copy into
# the repository. The checkout is read-only, so nothing is written into it.
HARNESS_ARGS=()
if [ ! -f "$WORK/test/access-control/GeneratedAccessMatrix.t.sol" ] \
    && [ ! -f "$WORK/test/access-control/GeneratedAccessMatrix.t.sol.example" ]; then
  HARNESS_ARGS=(--harness "$ART/GeneratedAccessMatrix.t.sol.example")
  note "the repository has no access-control harness: an unwired skeleton is in this run's artifacts"
fi

note "extracting access matrix from ASTs"
run_tool access-matrix python3 "$PIPELINE/tools/access-matrix/access_matrix.py" \
  --build-info "$WORK/out/build-info" \
  --out-json "$ART/ACCESS_CONTROL_MATRIX.json" \
  --out-md "$ART/ACCESS_CONTROL_MATRIX.md" \
  ${HARNESS_ARGS[@]+"${HARNESS_ARGS[@]}"} \
  || fail "access matrix extraction failed"

note "running access-control assertion suite"
run_tool_tolerate forge-access "access-control test results judged by stage 8 gate" \
  bash -c 'forge test --match-path "test/access-control/*" --match-test "test_matrix_.*" -vv --json > "$1" 2> "$2"' \
  _ "$ART/access-control-results.ndjson" "$ART/access-control-stderr.txt" \
  || note "access-control test run exited non-zero (gate evaluates access-control-results.ndjson)"

note "stage 8 run artifacts written to $ART"
exit 0
