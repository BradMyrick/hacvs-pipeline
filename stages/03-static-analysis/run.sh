#!/usr/bin/env bash
# Stage 3: spec linting & static analysis (PR tier)
# Gate: zero unsuppressed static warnings; 100% of suppression entries
#       cryptographically signed and structurally valid.
set -uo pipefail
umask 0000  # container-created evidence stays host-manageable (runners execute as root)
ENG="${ENGAGEMENT_DIR:-/engagement}"
TARGET="$ENG/target"; ART="$ENG/artifacts"
mkdir -p "$ART"
stage_fail=0
note() { echo "[stage-03] $*"; }
fail() { echo "[stage-03] FAIL: $*" | tee "$ART/stage-03-failures.txt" >&2; exit 1; }

cd "$TARGET" || { fail "target/ missing"; exit 1; }

note "tool versions"
slither --version 2>/dev/null | head -1 || fail "slither unavailable"
solhint --version 2>/dev/null || fail "solhint unavailable"
scribble --version 2>/dev/null || fail "scribble unavailable"

# --- Scribble: parse & validate inline specification annotations
note "scribble annotation instrumentation (spec parsing)"
mkdir -p /tmp/scribble-out
SOL_FILES="$(find src -name '*.sol' 2>/dev/null | tr '\n' ' ')"
REMAPS="$(grep -vE '^\s*(#|$)' remappings.txt 2>/dev/null | tr '\n' ';' | sed 's/;$//')"
SCRIBBLE_REMAP_FLAG=()
[ -n "$REMAPS" ] && SCRIBBLE_REMAP_FLAG=(--path-remapping "$REMAPS")
if [ -z "$SOL_FILES" ]; then
  note "no .sol sources under src/ (recorded: not a gate failure)"
elif scribble $SOL_FILES --output-mode flat --output /tmp/scribble-out/instrumented.sol \
    --instrumentation-metadata-file /tmp/scribble-out/metadata.json \
    "${SCRIBBLE_REMAP_FLAG[@]}" \
    > "$ART/scribble-output.txt" 2>&1; then
  note "scribble annotations parsed OK"
else
  rc=$?
  if grep -q "Found 0 annotations" "$ART/scribble-output.txt" 2>/dev/null; then
    note "scribble parsed sources: 0 annotations (0.7.10 flat-output crash bug bypassed)"
  elif grep -qi "no annotations" "$ART/scribble-output.txt" 2>/dev/null; then
    note "no scribble annotations found (recorded: not a gate failure)"
  else
    fail "scribble failed to parse annotations (rc=$rc): see artifacts/scribble-output.txt"
  fi
fi
ANNOTATIONS=$(grep -c "/// #if" -r src 2>/dev/null | awk -F: '{s+=$2} END {print s+0}')
note "annotation directives found in src/: ${ANNOTATIONS}"

# --- Slither (JSON + SARIF + triage checklist)
note "slither analysis"
slither . \
  --json "$ART/slither-report.json" \
  --sarif "$ART/slither-report.sarif" \
  --checklist > "$ART/slither-checklist.md" 2> "$ART/slither-stderr.txt" \
  || note "slither exited non-zero (findings present or config error: aggregator will judge)"

# --- Solhint (JSON), with the pipeline's rule set: its 18 security rules, as
#     errors. Nothing in the checkout decides what runs:
#       --config       replaces the checkout's own .solhint.json
#       --ignore-path  replaces its .solhintignore. That file takes sources out
#                      of the run, and the report does not say so.
#       --disc         turns off solhint's check for a newer version of itself,
#                      so the stage asks nothing of the npm registry.
#     A comment in a source switches rules off too (solhint-disable and its
#     forms), and no flag turns that off. So solhint lints a copy.
#     solhint_copy.py copies the .sol files under src/ to scratch, makes those
#     comments inert in the copies, on the same lines, and writes where they
#     are in the checkout. The checkout is read and never written.
#     solhint exits 0 with warnings and 255 when no file matched, so the report
#     is checked here and counted by the aggregator.
note "solhint analysis"
SOLHINT_COPY="$(mktemp -d /tmp/solhint-src.XXXXXX)" \
  || fail "no scratch directory for the solhint copy"
python3 /pipeline/stages/03-static-analysis/solhint_copy.py src "$SOLHINT_COPY/src" \
  "$ART/solhint-directives.json" \
  || fail "could not prepare the sources under src/ for solhint. No .sol file there, or one that could not be read or copied"
(
  cd "$SOLHINT_COPY" && solhint 'src/**/*.sol' --config /pipeline/stages/03-static-analysis/solhint.json \
    --ignore-path /dev/null --disc --formatter json
) > "$ART/solhint-report.json" 2> "$ART/solhint-stderr.txt"
rc=$?
rm -rf "$SOLHINT_COPY"
[ -s "$ART/solhint-report.json" ] \
  || fail "solhint wrote no report (exit $rc). A config error, or a source it could not read: see artifacts/solhint-stderr.txt"
python3 -c "import json,sys; sys.exit(0 if isinstance(json.load(open(sys.argv[1])), list) else 1)" \
  "$ART/solhint-report.json" || fail "artifacts/solhint-report.json is not a JSON list"
note "solhint exit $rc (1 when it found something; the aggregator judges)"

# --- Normalize + suppression governance
note "SARIF aggregation + suppression gating"
python3 /pipeline/tools/sarif-aggregator/sarif_aggregator.py \
  --slither-json "$ART/slither-report.json" \
  --solhint-json "$ART/solhint-report.json" \
  --suppressions .security-suppressions.json \
  --out "$ART/static-analysis-summary.json" \
  || fail "sarif aggregator failed"

note "summary:"
python3 -c "import json;d=json.load(open('$ART/static-analysis-summary.json'));print(json.dumps({k:d[k] for k in ('totals','invalid_suppressions') if k in d},indent=2))" 2>/dev/null || true

exit $stage_fail
