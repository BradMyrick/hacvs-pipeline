#!/usr/bin/env bash
# Stage 4: event completeness and indexing verification (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 04 copy

cd "$WORK" || fail "work copy missing"

note "building fresh build-info for AST extraction"
run_tool forge-build forge build --build-info --force || fail "forge build for AST failed"

# Hand over the audit unfiltered (no --suppressions flag): the Stage 4 gate
# checks audit.raw and applies ratified suppressions from governance/.
note "extracting mutation graph and event emission audit"
run_tool event-audit python3 "$PIPELINE/tools/event-audit/event_audit.py" \
  --build-info "$WORK/out/build-info" \
  --out "$ART/EVENT_EMISSION_AUDIT.json" \
  || fail "event audit engine failed"
note "stage 4 run artifacts written to $ART"
exit 0
