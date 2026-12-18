# Stage 14 Runbook: Cryptographic Attestation & Proof Packaging

**Cadence:** RELEASE tier · **Gate:** GO/NO-GO
**Spec criteria:** _Manifest digests recomputed from disk, HacvspBundleAttestation verified against review/REVIEWERS.json, mandatory report sections and pinned commit present, and a provenance statement (in-toto, SLSA provenance v0.2) whose subject is the report as it stands, whose source is the pinned commit and whose listed stage runs equal the ledger's latest verdicts for stages 1 to 13._

## What the runner and auditor do
1. **Assemble** (`hacvsp stage 14` runs `tools/attest/attest.py assemble`): renders `AUDIT_REPORT.md` at the engagement root with the pinned commit in the header and all five mandatory sections; hashes every bundle file into `artifacts/bundle-manifest.json` (with `bundle_digest`); appends a provenance statement to `artifacts/provenance.intoto.jsonl`. The statement is an in-toto Statement whose predicate follows the SLSA provenance v0.2 format (`https://slsa.dev/spec/v0.2/provenance`). Its subject is the report as written; its source material is the repository at the pinned commit; its `buildConfig` lists the ledger's latest run of every stage from 1 to 13. `lib/hacvsp/signing.py` (`provenance_statement`) is its one definition. It says where it is incomplete (`completeness` is false): the governance files and the review documents also shaped the report, and the client's dependencies are not listed.
2. **Sign** (auditor terminal action):
   ```bash
   hacvsp sign bundle --engagement <slug> --wallet ledger
   ```
   Recomputes all file digests from disk, builds `HacvspBundleAttestation`, writes `signatures/bundle-attestation.eip712.json` and `signatures/bundle-attestation.sig`, and verifies the signer against `review/REVIEWERS.json`.
3. **Verify** (`hacvsp gate 14 --engagement <slug>`): `hacvsp.gates.stage_14` checks the report's commit and mandatory sections; holds the provenance statement to the report (its subject is the SHA-256 of `AUDIT_REPORT.md` as it stands), to the engagement (its source is the pinned commit of that repository) and to the ledger (the stage runs it lists are the ledger's latest for stages 1 to 13); recomputes every file SHA-256 and `bundle_digest` from disk; and verifies `HacvspBundleAttestation` through pinned `cast 1.9.0`. Every check is recorded in the verdict when it passes as well as when it fails.

## When the gate names the statement or the ledger
- **"none of its N statement(s) has AUDIT_REPORT.md as its subject"**: no statement in the file describes the report on disk. Either the report changed after it was assembled, or the statement was written before 2026-12-18, when its subject was a hash of the engagement's name and the commit and named no file. Run `hacvsp stage 14` again, then sign the bundle again: the bundle digest changes with the statement.
- **"the report was assembled from other stage runs than the ledger holds"**: a stage ran after the assembly, and the report still shows the earlier run. The gate names the stage. Run `hacvsp stage 14` again and sign again.

## Published bundle (SPEC v0.2.0)
`AUDIT_REPORT.md` · `artifacts/sbom.cyclonedx.json` · `artifacts/ACCESS_CONTROL_MATRIX.json` · `artifacts/EVENT_EMISSION_AUDIT.json` · `artifacts/kontrol-proofs.json` · `artifacts/mutation-report.json` · `artifacts/mythril-results.json` · `artifacts/provenance.intoto.jsonl` · `signatures/bundle-attestation.sig`

## Publishing
The engagement directory (minus `target/`, `repo/`, `work/` and `.env`) is the audit bundle repository.

The draft and the published report come from one renderer, `lib/hacvsp/report.py`. `hacvsp report --engagement <slug>` writes an unsigned draft at `review/AUDIT_REPORT.draft.md` at any time, then prints what the ledger records of the bundle's signature: Stage 14's latest verdict, and to run `hacvsp gate 14` to judge the bundle as it stands. The published `AUDIT_REPORT.md` names where its signature is and what verifies it. It states no status of its own, because it is written before the signature exists.
