#!/usr/bin/env bash
# Stage 4: event completeness and indexing verification (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 04

cd "$TARGET" || fail "target/ missing"

TMP_OUT="$(mktemp -d /tmp/hacvsp-s04.XXXXXX)" || fail "could not create scratch build dir"

note "building fresh build-info for AST extraction"
run_tool forge-build forge build --build-info --force --out "$TMP_OUT/out" --cache-path "$TMP_OUT/cache" \
  || { rm -rf "$TMP_OUT"; fail "forge build for AST failed"; }

# Hand over the audit unfiltered (no --suppressions flag): the Stage 4 gate
# checks audit.raw and applies ratified suppressions from governance/.
note "extracting mutation graph and event emission audit"
run_tool event-audit python3 "$PIPELINE/tools/event-audit/event_audit.py" \
  --build-info "$TMP_OUT/out/build-info" \
  --out "$ART/EVENT_EMISSION_AUDIT.json" \
  || { rm -rf "$TMP_OUT"; fail "event audit engine failed"; }

rm -rf "$TMP_OUT"
note "stage 4 run artifacts written to $ART"
exit 0
