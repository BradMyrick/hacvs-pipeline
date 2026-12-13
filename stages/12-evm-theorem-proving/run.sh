#!/usr/bin/env bash
# Stage 12: EVM-level theorem proving via Kontrol/KEVM (RELEASE tier, long-running)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 12

# Q16 (confirmed 2026-12-13): disable Kontrol anonymous usage telemetry.
export KPROFILE_TELEMETRY_DISABLED=true

cd "$TARGET" || fail "target/ missing"
command -v kontrol >/dev/null 2>&1 || fail "kontrol binary not on PATH (must run in stage-12/kontrol image)"

MATCH="$(python3 -B -c "import json,sys; print((json.load(open(sys.argv[1])).get('applicability') or {}).get('kontrol_match', 'test_Proof*'))" "$ENG/engagement.json")"
note "proof match: ${MATCH}"

TMP_OUT="$(mktemp -d /tmp/hacvsp-s12.XXXXXX)" || fail "could not create scratch build dir"
run_tool forge-build forge build --build-info --force --out "$TMP_OUT/out" --cache-path "$TMP_OUT/cache" \
  || { rm -rf "$TMP_OUT"; fail "forge build failed"; }
mkdir -p "$ART/out/build-info"
cp "$TMP_OUT"/out/build-info/*.json "$ART/out/build-info/" 2>/dev/null \
  || { rm -rf "$TMP_OUT"; fail "no build-info JSON produced"; }
rm -rf "$TMP_OUT"

note "kontrol build"
run_tool "kontrol build" bash -c 'kontrol build > "$1" 2>&1' _ "$ART/kontrol-build.log" \
  || fail "kontrol build failed: see kontrol-build.log"

note "kontrol prove ($MATCH)"
run_tool "kontrol prove" bash -c 'timeout "$1" kontrol prove --match-test "$2" --workers 1 > "$3" 2> "$4"' \
  _ "${KONTROL_TIMEOUT:-1200}" "$MATCH" "$ART/kontrol-prove.log" "$ART/kontrol-prove.err" \
  || note "kontrol prove exited non-zero (gate evaluates kontrol-prove.log and kontrol-list.txt)"

note "kontrol list"
run_tool "kontrol list" bash -c 'kontrol list > "$1" 2>&1' _ "$ART/kontrol-list.txt" \
  || fail "kontrol list failed"

# Bundle summaries matching SPEC stage 12 artifacts_output (Stage 12 gate reads
# kontrol-list.txt and kontrol-prove.log directly).
PYTHONPATH="$PIPELINE/lib${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "$ART" <<'PY'
import json, pathlib, sys
from hacvsp import kontrol
art = pathlib.Path(sys.argv[1])
list_text = (art / "kontrol-list.txt").read_text() if (art / "kontrol-list.txt").is_file() else ""
try:
    records = kontrol.parse_list(list_text, "kontrol-list.txt")
except Exception:
    records = []
passed = sorted(r["name"] for r in records if r.get("status") == "PASSED")
failed = sorted(r["name"] for r in records if r.get("status") == "FAILED")
(art / "kontrol-proofs.json").write_text(json.dumps({
    "passed": passed, "failed": failed, "failed_count": len(failed),
    "total": len(records), "ok": len(failed) == 0 and len(passed) > 0,
}, indent=2) + "\n")
(art / "kontrol-coverage.json").write_text(json.dumps({
    "note": "kontrol 1.0.255 exposes no coverage metric; non-vacuity is documented in review/KONTROL_VACUITY.md",
    "proof_inventory": list_text[:4000],
}, indent=2) + "\n")
PY

note "stage 12 run artifacts written to $ART"
exit 0
