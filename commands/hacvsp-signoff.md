---
description: Drive the Stage 13 auditor sign-off flow (threat model, spec audit, EIP-712 wallet sign-off)
---

# /hacvsp-signoff: auditor review and wallet sign-off

Load the `kodr-audit` skill. This command drives the Stage 13 auditor lane.
The user is the auditor; you prepare drafts and verify evidence, while the auditor signs with a wallet.

1. **Pre-flight:** run `hacvsp status --engagement <slug>` and confirm stages 1 to 12 are GO at the pinned commit.
2. **Draft if absent** (in `engagements/<slug>/review/`):
   - `THREAT_MODEL.md`: Actor Matrix, Trust Boundaries, Economic Vectors, and MEV Exposure. Pull PUBLIC rows from `ACCESS_CONTROL_MATRIX.json`, event-audit findings, Mythril results, and fork-test oracle behavior.
   - `SPEC_AUDIT.md`: Invariant Completeness and Whitepaper Concordance. Map every business invariant to the test, fuzz property, or proof that checks it.
   - `MANUAL_REVIEW_SIGNOFF.md`: High-Risk Assembly, Internal Accounting, Suppression Audit, and Signature sections.
3. **Auditor review loop:** present the drafts so the auditor edits and finalizes each document.
4. **Wallet signatures:** the auditor runs from their host terminal using a wallet registered in `review/REVIEWERS.json` and pinned `cast 1.9.0`:
   - If any suppression or exception exists in `governance/`:
     `hacvsp sign ratifications --engagement <slug> --wallet ledger`
   - For Stage 13 sign-off:
     `hacvsp sign signoff --engagement <slug> --wallet ledger`
   (Also supports `--wallet trezor`, `--wallet browser`, or `--wallet account --account <name>`.)
5. **Verify:** run `hacvsp stage 13 --engagement <slug>` so the gate checks all mandatory sections, governance ratifications, and the EIP-712 wallet signature. Report the verdict, then proceed to Stage 14 (`hacvsp stage 14` + `hacvsp sign bundle`).
