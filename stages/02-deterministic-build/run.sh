#!/usr/bin/env bash
# Stage 2: deterministic build and bytecode size validation (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 02 copy

cd "$WORK" || fail "work copy missing"

TMP_BUILD="$(mktemp -d /tmp/hacvsp-s02.XXXXXX)" || fail "could not create scratch build dir"
cleanup_build() { rm -rf "$TMP_BUILD"; }
OUT_A="$TMP_BUILD/out-a"
OUT_B="$TMP_BUILD/out-b"

note "build #1 (out-a)"
run_tool forge-build-a forge build --build-info --force --out "$OUT_A" --cache-path "$TMP_BUILD/cache-a" \
  || { cleanup_build; fail "forge build #1 failed"; }

note "build #2 (out-b)"
run_tool forge-build-b forge build --build-info --force --out "$OUT_B" --cache-path "$TMP_BUILD/cache-b" \
  || { cleanup_build; fail "forge build #2 failed"; }

note "comparing out-a vs out-b byte-for-byte"
IDENTICAL=true
if diff -r "$OUT_A" "$OUT_B" > "$ART/reproducibility.diff" 2>&1; then
  note "builds are bit-for-bit identical"
else
  IDENTICAL=false
  note "builds differ (recorded in reproducibility.diff for the gate)"
fi

# Sizes, build counts, sealed build-info, canonical AST and compiler settings.
# measure_build.py places each contract under its source path, which forge 1.9.0
# records in the artifact's metadata.settings.compilationTarget.
run_tool measure-build python3 -B "$PIPELINE/stages/02-deterministic-build/measure_build.py" \
  "$WORK" "$OUT_A" "$OUT_B" "$ART" "$IDENTICAL" "$ENG/engagement.json" \
  2> "$ART/measure-build.err" \
  || { cleanup_build; fail "could not record the two builds: $(tail -n 1 "$ART/measure-build.err")"; }

note "generating reproducible manifest"
(cd "$TMP_BUILD" && find out-a -type f | sort | xargs sha256sum) > "$ART/reproducible-manifest.sha256" \
  || { cleanup_build; fail "manifest generation failed"; }

cleanup_build
note "stage 2 run artifacts written to $ART"
exit 0
