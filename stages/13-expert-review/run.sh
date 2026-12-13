#!/usr/bin/env bash
# Stage 13: auditor threat model, specification audit, and wallet sign-off (RELEASE tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 13

# Stage 13 is the human lane. The gate verifies review docs, governance
# ratification, and the EIP-712 wallet signature (signatures/signoff.*) via
# cast 1.9.0 against review/REVIEWERS.json. Signing happens on the auditor's
# device with `hacvsp sign signoff --engagement <slug> --wallet ...`.
note "recording review deliverable presence (gate verifies sections and wallet signature)"
run_tool stage13-check python3 -B - "$ENG" "$ART/stage-13-snapshot.json" <<'PY'
import json, pathlib, sys
eng, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
docs = ("review/THREAT_MODEL.md", "review/SPEC_AUDIT.md", "review/MANUAL_REVIEW_SIGNOFF.md",
        "artifacts/ACCESS_CONTROL_MATRIX.json",
        "signatures/signoff.eip712.json", "signatures/signoff.sig")
snap = {rel: (eng / rel).is_file() for rel in docs}
out.write_text(json.dumps(snap, indent=2, sort_keys=True) + "\n")
missing = [k for k, ok in snap.items() if not ok]
if missing:
    print(f"[stage-13] absent before gate: {', '.join(missing)}")
    if "signatures/signoff.sig" in missing:
        print("[stage-13] sign from the host terminal: hacvsp sign signoff --engagement <slug> --wallet ledger")
PY

note "stage 13 run sealed at $ART"
exit 0
