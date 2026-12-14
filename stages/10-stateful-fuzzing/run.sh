#!/usr/bin/env bash
# Stage 10: property-based testing and stateful fuzzing (RELEASE tier, long-running)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 10

cd "$TARGET" || fail "target/ missing"

ENGINES="$(python3 -B -c "import json,sys; print(' '.join((json.load(open(sys.argv[1])).get('applicability') or {}).get('fuzz_engines', ['forge'])))" "$ENG/engagement.json")"
INV_RUNS="${HACVSP_INV_RUNS:-100000}"
INV_DEPTH="${HACVSP_INV_DEPTH:-500}"
note "engines: ${ENGINES} | invariant runs=${INV_RUNS} depth=${INV_DEPTH}"

TMP_OUT="$(mktemp -d /tmp/hacvsp-s10.XXXXXX)" || fail "could not create scratch build dir"
run_tool forge-build forge build --build-info --force --out "$TMP_OUT/out" --cache-path "$TMP_OUT/cache" \
  || { rm -rf "$TMP_OUT"; fail "forge build failed"; }
mkdir -p "$ART/out/build-info"
cp "$TMP_OUT"/out/build-info/*.json "$ART/out/build-info/" 2>/dev/null \
  || { rm -rf "$TMP_OUT"; fail "no build-info JSON produced"; }
rm -rf "$TMP_OUT"

if [[ " $ENGINES " == *" forge "* ]]; then
  note "forge invariant engine"
  run_tool forge bash -c 'forge test --match-contract Invariant --fuzz-runs "$1" --invariant-depth "$2" --json > "$3" 2> "$4"' \
    _ "$INV_RUNS" "$INV_DEPTH" "$ART/invariant-results.ndjson" "$ART/invariant-stderr.txt" \
    || note "forge invariant run exited non-zero (gate evaluates invariant-results.ndjson)"
fi

if [[ " $ENGINES " == *" echidna "* ]]; then
  note "echidna engine"
  ECH_TARGET="$(python3 -B -c "import json,sys; print((json.load(open(sys.argv[1])).get('applicability') or {}).get('echidna_contract', ''))" "$ENG/engagement.json")"
  ECH_CFG="fuzz/echidna.yaml"
  [ -f "$ECH_CFG" ] || ECH_CFG="$PIPELINE/templates/workstation/fuzz/echidna.yaml"
  cp "$ECH_CFG" "$ART/echidna-config.yaml"
  [ -n "$ECH_TARGET" ] || fail "echidna declared in fuzz_engines without applicability.echidna_contract"
  run_tool echidna bash -c 'echidna . --contract "$1" --config "$2" --format json > "$3" 2> "$4"' \
    _ "$ECH_TARGET" "$ART/echidna-config.yaml" "$ART/echidna-report.txt" "$ART/echidna-stderr.txt" \
    || note "echidna exited non-zero (gate evaluates echidna-report.txt)"
fi

if [[ " $ENGINES " == *" medusa "* ]]; then
  note "medusa engine"
  MED_SRC="fuzz/medusa.json"
  [ -f "$MED_SRC" ] || MED_SRC="$PIPELINE/templates/workstation/fuzz/medusa.json"
  # Medusa resolves platformConfig.target relative to the config file's directory,
  # so write the absolute target path into the sealed medusa-config.json.
  python3 -B - "$MED_SRC" "$ART/medusa-config.json" "$(readlink -f "$TARGET")" <<'PY' || fail "could not prepare medusa-config.json"
import json, pathlib, sys
cfg = json.loads(pathlib.Path(sys.argv[1]).read_text())
comp = cfg.setdefault("compilation", {})
pconf = comp.setdefault("platformConfig", {})
pconf["target"] = sys.argv[3]
pathlib.Path(sys.argv[2]).write_text(json.dumps(cfg, indent=2) + "\n")
PY
  run_tool medusa bash -c 'medusa fuzz --config "$1" > "$2" 2> "$3"' \
    _ "$ART/medusa-config.json" "$ART/medusa-report.txt" "$ART/medusa-stderr.txt" \
    || note "medusa exited non-zero (gate evaluates medusa-report.txt)"
fi

note "stage 10 run artifacts written to $ART"
exit 0
