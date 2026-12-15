#!/usr/bin/env bash
# Stage 14: evidence bundle assembly and wallet attestation (RELEASE tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 14

note "assembling evidence bundle (report, manifest, provenance)"
run_tool attest-assemble python3 "$PIPELINE/tools/attest/attest.py" assemble --engagement "$ENG" \
  || fail "bundle assembly failed"

# Copy manifest snapshot into the run for the seal record; the Stage 14 gate
# recomputes every file's SHA-256 from disk and verifies HacvspBundleAttestation
# in signatures/bundle-attestation.{eip712.json,sig} via cast 1.9.0.
if [ -f "$ENG/artifacts/bundle-manifest.json" ]; then
  cp "$ENG/artifacts/bundle-manifest.json" "$ART/bundle-manifest.json"
fi
if [ ! -f "$ENG/signatures/bundle-attestation.sig" ] || [ ! -f "$ENG/signatures/bundle-attestation.eip712.json" ]; then
  note "bundle attestation not signed yet; sign from the host terminal:"
  note "  hacvsp sign bundle --engagement $(basename "$ENG") --wallet ledger"
fi

note "stage 14 run sealed at $ART"
exit 0
