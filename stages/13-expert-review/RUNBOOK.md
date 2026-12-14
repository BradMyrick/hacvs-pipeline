# Stage 13 Runbook: Auditor Threat Model & Frontier Review

**Cadence:** RELEASE tier · **Gate:** GO/NO-GO (the auditor signs via EIP-712 wallet signature)

**Spec criteria:** _A wallet signature from a registered auditor that covers the threat model, the spec audit, the sign-off document, the access matrix, and every ratification._

## Division of labor
| Actor | Does |
|---|---|
| **Auditor (kodr.pro)** | spec-vs-whitepaper audit, privilege/governance escalation mapping against `ACCESS_CONTROL_MATRIX.json`, economic/oracle/MEV analysis, composability review, final ratification of `governance/suppressions.json` and `governance/EXCEPTIONS.json`, wallet sign-off |
| **Frontier Model Auxiliary Triage** (OpenCode agent session) | adversarial commit-diff analysis, semantic business-logic checklist vs whitepaper, corpus-completeness review of hevm/Kontrol proofs |
| **AiWrangler MCP** | guards agent triage work and records owner acknowledgements (`wrangler_ack`) |

## Deliverables (verified directly by `hacvsp.gates.stage_13`)
- `review/THREAT_MODEL.md`: sections **Actor Matrix, Trust Boundaries, Economic Vectors, MEV Exposure**
- `review/SPEC_AUDIT.md`: sections **Invariant Completeness, Whitepaper Concordance**
- `review/MANUAL_REVIEW_SIGNOFF.md`: sections **High-Risk Assembly, Internal Accounting, Suppression Audit, Signature**
- `artifacts/ACCESS_CONTROL_MATRIX.json`

## Wallet signing flow (fail-closed)
```bash
# 1. The auditor reviews and edits the three docs in engagements/<slug>/review/
# 2. If any suppression or exception exists in governance/, ratify both roots:
hacvsp sign ratifications --engagement <slug> --wallet ledger
# 3. Sign Stage 13 sign-off (covers docs, roots, access matrix, toolchain):
hacvsp sign signoff --engagement <slug> --wallet ledger
# 4. Run Stage 13 and evaluate its gate:
hacvsp stage 13 --engagement <slug>
```
`hacvsp.gates.stage_13` rebuilds the `HacsvpStageSignoff` typed data from the engagement's files and verifies `signatures/signoff.{eip712.json,sig}` via pinned `cast 1.9.0` against `review/REVIEWERS.json`.

## The `/hacvsp-signoff` command drives this flow conversationally.
