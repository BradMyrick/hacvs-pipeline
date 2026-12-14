#!/usr/bin/env bash
# Stage 6: standards compliance and conformance suite (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 06 copy

cd "$WORK" || fail "work copy missing"

ERCS="$(python3 -B -c "import json,sys; print('\n'.join((json.load(open(sys.argv[1])).get('applicability') or {}).get('erc_standards', [])))" "$ENG/engagement.json")"
note "applicable standards: ${ERCS:-NONE DECLARED}"

if [ -z "$ERCS" ]; then
  fail "engagement.json applicability.erc_standards is empty; declare standards or NONE at intake"
fi
if [ "$ERCS" = "NONE" ]; then
  note "no ERC standards applicable (declared NONE at intake)"
  run_tool intake-none true
  exit 0
fi

[ -d test/compliance ] || fail "test/compliance/ missing"

note "running compliance suite"
run_tool_tolerate forge "compliance test results judged by stage 6 gate" \
  bash -c 'forge test --match-path "test/compliance/*" -vv --json > "$1" 2> "$2"' \
  _ "$ART/compliance-results.ndjson" "$ART/compliance-stderr.txt" \
  || note "forge compliance test exited non-zero (gate evaluates compliance-results.ndjson)"

note "stage 6 run artifacts written to $ART"
exit 0
