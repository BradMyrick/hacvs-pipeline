#!/usr/bin/env bash
# Stage 3: spec linting and static analysis (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 03 copy

cd "$WORK" || fail "work copy missing"

note "tool versions"
slither --version 2>/dev/null | head -1 || fail "slither unavailable"
solhint --version 2>/dev/null || fail "solhint unavailable"
scribble --version 2>/dev/null || fail "scribble unavailable"

# --- Scribble: parse inline specification annotations when present
ANNOTATIONS=$(grep -c "/// #if" -r src 2>/dev/null | awk -F: '{s+=$2} END {print s+0}')
note "scribble annotation directives in src/: ${ANNOTATIONS}"
SOL_FILES="$(find src -name '*.sol' 2>/dev/null | tr '\n' ' ')"
REMAPS="$(grep -vE '^\s*(#|$)' remappings.txt 2>/dev/null | tr '\n' ';' | sed 's/;$//')"
SCRIBBLE_REMAP_FLAG=()
[ -n "$REMAPS" ] && SCRIBBLE_REMAP_FLAG=(--path-remapping "$REMAPS")
if [ "$ANNOTATIONS" -gt 0 ] && [ -n "$SOL_FILES" ]; then
  SCRIB_TMP="$(mktemp -d /tmp/scribble-out.XXXXXX)"
  run_tool scribble scribble $SOL_FILES --output-mode flat \
    --output "$SCRIB_TMP/instrumented.sol" \
    --instrumentation-metadata-file "$SCRIB_TMP/metadata.json" \
    "${SCRIBBLE_REMAP_FLAG[@]}" > "$ART/scribble-output.txt" 2>&1 \
    || { rm -rf "$SCRIB_TMP"; fail "scribble failed to parse annotations: see scribble-output.txt"; }
  rm -rf "$SCRIB_TMP"
else
  printf '0 annotations in src/\n' > "$ART/scribble-output.txt"
fi

# --- Slither (JSON + SARIF + checklist). Its crytic-compile runs `forge clean`
#     and `forge build` in the project directory, which is the copy: none of
#     that reaches the checkout.
# Pass an explicit empty config file so a checkout slither.config.json cannot
# exclude detectors, and pass --show-ignored-findings so inline comments cannot
# silence detectors. Slither 0.11.6 exits 255 whenever any detector fires; the
# Stage 3 gate reads slither-report.json directly and applies ratified suppressions.
note "slither analysis"
SLITHER_CFG="$(mktemp /tmp/slither-empty-cfg.XXXXXX.json)"
printf '{}\n' > "$SLITHER_CFG"
run_tool_tolerate slither "findings judged by stage 3 gate" \
  bash -c 'slither . --config-file "$1" --show-ignored-findings --json "$2" --sarif "$3" --checklist > "$4" 2> "$5"' \
  _ "$SLITHER_CFG" "$ART/slither-report.json" "$ART/slither-report.sarif" "$ART/slither-checklist.md" "$ART/slither-stderr.txt" \
  || note "slither exited non-zero (findings present or error: gate evaluates slither-report.json)"
rm -f "$SLITHER_CFG"
[ -s "$ART/slither-report.json" ] || fail "slither wrote no slither-report.json: see slither-stderr.txt"

# --- Solhint (JSON) on a copy of src/ with solhint-disable/enable comments made inert
note "solhint analysis"
SOLHINT_COPY="$(mktemp -d /tmp/solhint-src.XXXXXX)" \
  || fail "no scratch directory for the solhint copy"
run_tool solhint-copy python3 "$PIPELINE/stages/03-static-analysis/solhint_copy.py" \
  src "$SOLHINT_COPY/src" "$ART/solhint-directives.json" \
  || { rm -rf "$SOLHINT_COPY"; fail "could not prepare src/ copy for solhint"; }
run_tool_tolerate solhint "findings judged by stage 3 gate" \
  bash -c 'cd "$1" && solhint "src/**/*.sol" --config "$2" --ignore-path /dev/null --disc --formatter json > "$3" 2> "$4"' \
  _ "$SOLHINT_COPY" "$PIPELINE/stages/03-static-analysis/solhint.json" "$ART/solhint-report.json" "$ART/solhint-stderr.txt" \
  || note "solhint exited non-zero (findings judged by stage 3 gate)"
rm -rf "$SOLHINT_COPY"
[ -s "$ART/solhint-report.json" ] || fail "solhint wrote no report: see solhint-stderr.txt"

# --- Aggregator summary for UI inbox (informational; gate reads primary reports directly)
SUPP_ARG=()
if [ -f "$ENG/governance/suppressions.json" ]; then
  SUPP_ARG=(--suppressions "$ENG/governance/suppressions.json")
elif [ -f "$WORK/.security-suppressions.json" ]; then
  SUPP_ARG=(--suppressions "$WORK/.security-suppressions.json")
fi
run_tool_tolerate sarif-aggregator "summary is informational; gate reads primary reports" \
  python3 "$PIPELINE/tools/sarif-aggregator/sarif_aggregator.py" \
    --slither-json "$ART/slither-report.json" \
    --solhint-json "$ART/solhint-report.json" \
    "${SUPP_ARG[@]}" \
    --out "$ART/static-analysis-summary.json" \
  || note "sarif-aggregator exited non-zero (recorded)"

note "stage 3 run artifacts written to $ART"
exit 0
