#!/usr/bin/env bash
# Stage 7: concrete unit, differential, and fork testing plus lcov coverage (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 07 copy

cd "$WORK" || fail "work copy missing"

FORK_REQUIRED="$(python3 -B -c "import json,sys; print((json.load(open(sys.argv[1])).get('applicability') or {}).get('fork_tests_required', False))" "$ENG/engagement.json")"

# --- Unit suite, once: forge's JSON is the evidence the gate reads. The text for
#     reading is written from that JSON (summarize.py). forge coverage runs the
#     tests a second time under its instrumentation; forge 1.9.0 has no
#     `forge test --coverage` (captured 2026-12-14). Until that day a bare
#     `forge test -vvv --gas-report --summary` ran the suite a third time, and
#     no tools.ndjson recorded it.
note "forge test (unit suite, JSON)"
run_tool_tolerate forge-unit "unit test results judged by stage 7 gate" \
  bash -c 'forge test --no-match-path "test/{differential,fork,invariant,proofs}/*" --json > "$1" 2> "$2"' \
  _ "$ART/unit-results.ndjson" "$ART/unit-stderr.txt" \
  || note "forge unit test exited non-zero (gate evaluates unit-results.ndjson)"
run_tool unit-summary env PYTHONPATH="$PIPELINE/lib" python3 -B \
  "$PIPELINE/stages/07-unit-diff-fork/summarize.py" "$ART/unit-results.ndjson" "$ART/unit-results.txt" \
  || fail "could not write unit-results.txt from unit-results.ndjson"

# --- Differential suite. A suite is a directory with a test file in it: the
# scaffold ships test/differential/README.md, and running forge on no test is
# not evidence of one.
HAS_DIFF=false
if suite_has_tests test/differential; then
  HAS_DIFF=true
  note "differential suite"
  run_tool_tolerate forge-differential "differential results judged by stage 7 gate" \
    bash -c 'forge test --match-path "test/differential/*" -vv --json > "$1" 2> "$2"' \
    _ "$ART/differential-results.ndjson" "$ART/differential-stderr.txt" \
    || note "forge differential exited non-zero (gate evaluates)"
fi

# --- Fork suite (mainnet fork via RPC)
HAS_FORK=false
if suite_has_tests test/fork; then
  if [ -n "${HACVSP_FORK_RPC:-}" ]; then
    HAS_FORK=true
    note "fork suite (via HACVSP_FORK_RPC)"
    run_tool_tolerate forge-fork "fork results judged by stage 7 gate" \
      bash -c 'forge test --match-path "test/fork/*" -vv --fork-url "$1" --json > "$2" 2> "$3"' \
      _ "$HACVSP_FORK_RPC" "$ART/fork-results.ndjson" "$ART/fork-stderr.txt" \
      || note "forge fork exited non-zero (gate evaluates)"
  elif [ "$FORK_REQUIRED" = "True" ]; then
    fail "test/fork/ exists and fork_tests_required=true but HACVSP_FORK_RPC is unset"
  else
    note "test/fork/ present without HACVSP_FORK_RPC and fork_tests_required=false (recorded)"
  fi
fi

python3 -B - "$ART/suites.json" "$HAS_DIFF" "$HAS_FORK" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps({
    "unit": True,
    "differential": sys.argv[2] == "true",
    "fork": sys.argv[3] == "true",
}, indent=2) + "\n")
PY

# --- Coverage (lcov is primary evidence; gate recomputes from it)
note "forge coverage"
run_tool forge-coverage bash -c 'forge coverage --match-path "test/*" --report lcov --report-file "$1" > "$2" 2>&1' \
  _ "$ART/coverage.lcov" "$ART/coverage-stdout.txt" \
  || fail "forge coverage failed: see coverage-stdout.txt"

note "stage 7 run artifacts written to $ART"
exit 0
