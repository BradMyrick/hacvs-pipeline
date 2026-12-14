# Stage 14 Runbook: Cryptographic Attestation & Proof Packaging

**Cadence:** RELEASE tier · **Gate:** GO/NO-GO
**Spec criteria:** _Manifest digests recomputed from disk, HacsvpBundleAttestation verified against review/REVIEWERS.json, mandatory report sections and pinned commit present._

## What the runner and auditor do
1. **Assemble** (`hacvsp stage 14` runs `tools/attest/attest.py assemble`): renders `AUDIT_REPORT.md` at the engagement root with the pinned commit in the header and all five mandatory sections; hashes every bundle file into `artifacts/bundle-manifest.json` (with `bundle_digest`); appends an in-toto statement to `artifacts/provenance.intoto.jsonl`.
2. **Sign** (auditor terminal action):
   ```bash
   hacvsp sign bundle --engagement <slug> --wallet ledger
   ```
   Recomputes all file digests from disk, builds `HacsvpBundleAttestation`, writes `signatures/bundle-attestation.eip712.json` and `signatures/bundle-attestation.sig`, and verifies the signer against `review/REVIEWERS.json`.
3. **Verify** (`hacvsp gate 14 --engagement <slug>`): `hacvsp.gates.stage_14` checks the report commit and mandatory sections, validates `artifacts/provenance.intoto.jsonl`, recomputes every file SHA-256 and `bundle_digest` from disk, and verifies `HacsvpBundleAttestation` through pinned `cast 1.9.0`.

## Published bundle (SPEC v0.2.0)
`AUDIT_REPORT.md` · `artifacts/sbom.cyclonedx.json` · `artifacts/ACCESS_CONTROL_MATRIX.json` · `artifacts/EVENT_EMISSION_AUDIT.json` · `artifacts/kontrol-proofs.json` · `artifacts/mutation-report.json` · `artifacts/mythril-results.json` · `artifacts/provenance.intoto.jsonl` · `signatures/bundle-attestation.sig`

## Publishing
The engagement directory (minus `target/`, `repo/`, `work/` and `.env`) is the audit bundle repository. `hacvsp report --engagement <slug>` regenerates an unsigned draft at `review/AUDIT_REPORT.draft.md` any time.
