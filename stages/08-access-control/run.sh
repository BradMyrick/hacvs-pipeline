#!/usr/bin/env bash
# Stage 8: access control and privilege matrix validation (RELEASE tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 08

cd "$TARGET" || fail "target/ missing"

TMP_OUT="$(mktemp -d /tmp/hacvsp-s08.XXXXXX)" || fail "could not create scratch build dir"

note "building fresh build-info for access matrix extraction"
run_tool forge-build forge build --build-info --force --out "$TMP_OUT/out" --cache-path "$TMP_OUT/cache" \
  || { rm -rf "$TMP_OUT"; fail "forge build failed"; }

note "extracting access matrix from ASTs"
run_tool access-matrix python3 "$PIPELINE/tools/access-matrix/access_matrix.py" \
  --build-info "$TMP_OUT/out/build-info" \
  --out-json "$ART/ACCESS_CONTROL_MATRIX.json" \
  --out-md "$ART/ACCESS_CONTROL_MATRIX.md" \
  || { rm -rf "$TMP_OUT"; fail "access matrix extraction failed"; }
rm -rf "$TMP_OUT"

note "running access-control assertion suite"
run_tool_tolerate forge-access "access-control test results judged by stage 8 gate" \
  bash -c 'forge test --match-path "test/access-control/*" --match-test "test_matrix_.*" -vv --json > "$1" 2> "$2"' \
  _ "$ART/access-control-results.ndjson" "$ART/access-control-stderr.txt" \
  || note "access-control test run exited non-zero (gate evaluates access-control-results.ndjson)"

note "stage 8 run artifacts written to $ART"
exit 0
