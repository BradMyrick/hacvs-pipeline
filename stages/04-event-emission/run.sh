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

# The handoff to triage (the plan's section 5.11): what the audit found, by id. One
# module writes it here and the Stage 4 gate derives it again from the audit.
_hacvsp_py - "$ART/EVENT_EMISSION_AUDIT.json" "$ART/TRIAGE_HANDOFF.json" \
    "$(basename "$ENGAGEMENT_DIR")" <<'HANDOFF' || fail "the handoff to triage was not written"
import sys
from pathlib import Path
from hacvsp import handoff
handoff.write(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
HANDOFF
note "stage 4 run artifacts written to $ART"
exit 0
