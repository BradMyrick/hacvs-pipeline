---
name: kodr-audit
description: End-to-end audit engagement methodology for Kodr.pro: intake, tiered execution, triage, expert checkpoints, threat modeling, spec audit, sign-off, and bundle publication using HACVSP. Use when the user asks to AUDIT a contract repo or produce a Kodr.pro audit deliverable. Load hacvsp first for the operator mechanics. For contract-safety domain knowledge during review, also load blockchain-contract-safety, blockchain-gas-mev, blockchain-bridges-security as applicable.
version: 0.2.0
---

# Skill: Kodr.pro Audit Engagement

## System Reference: Expert-in-the-Loop Assurance (RFC-Style Methodology)

### 1. Core Model

An audit is an **engagement** (`hacvsp audit <repo>`), taken from intake to a
published bundle. The agent automates evidence; the auditor (the user) is the
authority at defined checkpoints. Automation never replaces judgment on:
business-logic correctness, economic design, threat-model completeness.

Residual risk statement (quote in every deliverable): assurance is bounded by
specification completeness and expert-review quality, and is no guarantee
against novel economic attacks.

### 2. Engagement Flow (execute in order)

**Step 1: Intake (ask the user; write answers into `engagements/<slug>/intake.md` + `engagement.json`):**
1. Architecture: proxy pattern(s)? Diamond facets? upgradeable?
2. Standards: which ERCs apply (or NONE)?
3. Core contracts for mutation triage?
4. External integrations: oracles, DEXs, lenders → fork-test scope?
5. Mainnet-fork RPC available (name only; value → engagement `.env`)?
6. Baseline commit for upgrade diffs (or first audit)?
7. Client whitepaper/docs URL for the spec audit?
Then: `hacvsp audit <repo> --commit <sha> --name <slug>`; fill applicability.

**Step 2: PR tier.** run stages 1→7 sequentially. On NO_GO:
triage the failure list from the ledger (`hacvsp status`), fix target repo
issues (with user consent), or draft a signed suppression, then `hacvsp gate N`.

**Step 3: Checkpoint (user).** ratify suppressions + coverage exceptions.
Present: findings table, proposed suppressions with justifications, coverage
gaps with exception drafts. The user signs or rejects.

**Step 4: Release tier.** stages 8→12 (9/10/12 usually `--detach` overnight).
**Step 5: Stage 13 (the auditor's lane; the agent prepares drafts).**
- Draft `review/THREAT_MODEL.md`, sections: Actor Matrix, Trust Boundaries,
  Economic Vectors, MEV Exposure. Mine evidence: ACCESS_CONTROL_MATRIX.json
  PUBLIC rows, event audit gaps, mythril delegatecall/selfdestruct hits,
  fork-test oracle behavior.
- Draft `review/SPEC_AUDIT.md`, sections: Invariant Completeness, Whitepaper
  Concordance. Map every stated invariant to its enforcing test/proof.
- As agent (frontier-model triage): adversarial diff analysis (commit range),
  semantic checklist vs whitepaper, corpus-completeness review of proofs. Each
  under Rule 5: planned, checked, and left uncommitted until after the sign-off.
- Before the auditor signs: `hacvsp acks --engagement <slug>` (Rule 5).
- The auditor reviews, edits, and signs (`/hacvsp-signoff` drives the signing).
**Step 6: Stage 14.** `hacvsp stage 14` assembles the bundle (`AUDIT_REPORT.md`,
artifacts, provenance, `bundle-manifest.json`); the auditor signs with
`hacvsp sign bundle --engagement <slug> --wallet ...` and verifies with `hacvsp gate 14`. Publish the engagement dir.

### 3. Operational Rules

* **Rule 1 (Never skip intake).** Empty applicability lists fail closed: a
  Diamond nobody declared is a Diamond no stage looks for.
* **Rule 2 (Triage before suppression).** A suppression is a finding the
  auditor accepts, with a written justification that Stage 13 ratifies.
* **Rule 3 (Evidence-first reporting).** Every claim in a deliverable cites a
  ledger verdict, an artifact file, or a signed suppression. No vibes.
* **Rule 4 (Frontier-model boundaries).** The agent drafts and cross-checks;
  it never signs. Structural signoff mode is dry-run only.
* **Rule 5 (AiWrangler inside the engagement).** The engagement is a git
  repository of its own, with its own AiWrangler config and corpus. Work in
  it with the engagement as `dir`. `wrangler_config` first: it must report
  the engagement's own config and egress as the client allowed or refused it.
  `hacvsp corpus --engagement <slug>` again after `engagement.json`,
  `intake.md` or `governance/` changes, and before a check, never after it.
  `wrangler_plan` before triage or review text is written.
  `wrangler_check` before work is called done. `wrangler_ack` when a check
  asks for human review: the owner confirms it in his terminal or the editor,
  and the agent never acknowledges and never signs. Commit work at each
  milestone; leave the last of it uncommitted until after the sign-off.
  Before it: check, change nothing, `hacvsp acks --engagement <slug>`, sign.
  Stage 13's gate judges that export. Where the client has not allowed
  third-party egress, the latest check must be degraded for egress alone and
  must have raised no finding of any severity, and the report says the triage
  was checked by the deterministic gates only. Where the client has allowed
  it, the latest check must not be degraded, must have examined at least one
  file, and must have passed or have every review and human finding
  acknowledged. In both, nothing may be uncommitted that the check did not
  list and the pipeline did not write.
* **Rule 6 (Deployment verification).** If addresses are declared, map each to
  Sourcify/explorer exact-match evidence in the assurance doc.

### 4. NO_GO Triage Playbook

| Gate failure | First response |
|---|---|
| Stage 1 CVEs | check advisory relevance to Solidity libs; suppress with justification or bump pin |
| Stage 2 non-reproducible | find nondeterminism (metadata, paths, timestamps) |
| Stage 3 static findings | classify true/false-positive; fix code or sign suppression |
| Stage 4 missing events | add events (correct fix); suppression only for view-adjacent edge |
| Stage 5 collisions | STOP: layout rework or explicit migration plan; never suppress |
| Stage 7 coverage | add tests; exceptions only for unreachable compiler artifacts |
| Stage 8 access | STOP if a PUBLIC row surprises the auditor: potential critical |
| Stage 9 survivors | write the missing assertion; equivalence only with proof |
| Stage 10 violations | STOP: reproduce, minimize, treat as critical until dismissed |
| Stage 11 counterexamples | STOP: concrete attack path; treat as finding |
| Stage 12 failed proofs | STOP: bytecode-level counterexample; treat as critical |
| Stage 13 unsigned | the expert must actually sign; no automation shortcut |
| Stage 13 `aiwrangler.*` | run `hacvsp acks` again after the last check and sign after it; an absent or stale export, an open finding, a listed file changed, or an unlisted uncommitted file is NO_GO (Rule 5) |

### 5. Deliverable Quality Bar

- AUDIT_REPORT.md renders all five mandatory sections with the ledger table and pinned commit hash.
- Suppression inventory complete: tool, rule id, file/line, justification,
  reviewer, commit SHA.
- Threat model names every actor with capability + motivation; every trust
  boundary has a compensating control mapped to a stage or suppression.
