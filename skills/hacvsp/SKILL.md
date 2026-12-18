---
name: hacvsp
description: Operate kodr.pro's smart contract audit pipeline (HACVSP v0.2.0): run stages and gates, manage engagements, verify the pinned toolchain, scaffold pipeline-compliant contracts, and read gate ledgers. Use for ANY task involving hacvsp, gate verdicts, stage runners, suppressions governance, or the contract workstation. For end-to-end audit engagement methodology, load kodr-audit after this.
version: 0.2.0
---

# Skill: HACVSP Pipeline Operator

## System Reference: Fail-Closed Gated Verification (RFC-Style Engineering Spec)

### 1. Core Model

HACVSP is a **fail-closed, two-cadence** smart contract audit pipeline for EVM contracts.
Ground truth is `SPEC.json` in the repository root (`bin/hacvsp` resolves it). Four properties are non-negotiable:

1. **Binary gates.** Every stage ends GO, NO_GO, or DRY_RUN. Anything missing,
   errored, or ambiguous is NO_GO; escapes or capped runs are DRY_RUN.
2. **Fail-closed defaults.** Missing artifact, unparseable report, unfrozen
   toolchain pin, absent wallet signature -> the gate fails.
3. **The spec checks the pipeline.** `hacvsp verify` cross-checks the
   implementation against SPEC.json; drift is a build error.
4. **The auditor in the loop.** Stage 13 is the auditor's lane; automation
   prepares, the auditor rules. A suppression needs a justification and a
   wallet-signed ratification verified by the gate.

### 2. Cadences (SPEC v0.2.0)

| Tier | Stages | Runs on |
|---|---|---|
| PR commit | 1 dependency/supply-chain · 2 deterministic build · 3 static analysis · 4 events · 5 storage/upgrade · 6 ERC conformance · 7 unit/differential/fork (>=95% cov) | every PR |
| Release gate | 8 access matrix · 9 mutation (>=90% kill) · 10 stateful fuzzing (forge+echidna+medusa) · 11 symbolic/BMC (SMTChecker+hevm+Mythril) · 12 Kontrol EVM checking · 13 auditor review (HUMAN) · 14 wallet attestation & bundle | release |

Stages 11 and 12: solc's SMTChecker (chc + z3 + assert) and hevm work at the source
level, and Kontrol (KEVM, in its own digest-pinned image) checks Foundry
tests at the bytecode level, with per-proof vacuity rationale in `review/KONTROL_VACUITY.md`.

### 3. Operational Rules

* **Rule 1 (Doctor before stages).** `hacvsp doctor` verifies docker, frozen
  pins (`docker/pins.env`), image digests, pinned `cast 1.9.0` on PATH, and which
  uid the tools image's containers write as. Where that is another uid than the
  CLI's, it fails under a umask that closes the directories a run makes and names
  the two settings the host needs (docs/OPERATIONS.md, section 8).
* **Rule 2 (Ordering).** `hacvsp stage N` refuses to run if an earlier stage
  in the same cadence is missing or NO_GO. `--force` overrides and marks the
  run `DRY_RUN`.
* **Rule 3 (Ledger is truth).** `engagements/<slug>/GATE_LEDGER.json` holds
  append-only verdicts; latest after any `superseded` record wins; cadence
  rollup is GO only when every stage is GO on the same commit, tools image
  digest, and profile. Check `hacvsp status --engagement <slug> [--json]`.
* **Rule 4 (Long-runners detach).** Stages 9, 10, 12 run overnight:
  `hacvsp stage N --engagement <slug> --detach`, then `hacvsp logs N`,
  then `hacvsp gate N --run <run_id>` when finished.
* **Rule 5 (Suppressions).** `governance/suppressions.json` entries specify
  tool, finding_id, file, line_range/function/package, commit, justification,
  and reviewer. Entries take effect only under an EIP-712 `HacvspRatification`
  signed with `hacvsp sign ratifications --engagement <slug> --wallet ...`.
* **Rule 6 (Secrets discipline).** RPC URLs live in `engagements/<slug>/.env`
  (0600, gitignored), which reaches Stage 7's container alone. Log names, never values.
* **Rule 7 (Deletion policy).** Evidence, engagement data, pins, and work
  directories stay intact. Each run keeps its own copy of the pinned commit
  under `engagements/<slug>/work/<run_id>/`. A copy the CLI could not complete
  stays as `work/<run_id>.incomplete-<timestamp>/`.
* **Rule 8 (Checkout is read-only).** Stages 1 to 12 run in the run's copy of
  the pinned commit, with `target/` mounted read-only. `run.tree_clean_after`
  fails a run after which the clone differs from before it, ignored files
  included.

### 4. CLI Reference (bin/hacvsp)

```
hacvsp init NAME [--dir DIR]              # scaffold pipeline-compliant Foundry project
hacvsp audit REPO [--commit SHA] [--name SLUG]
hacvsp stage N --engagement SLUG [--detach] [--force]
hacvsp gate N --engagement SLUG [--run ID] # re-evaluate a gate against one run
hacvsp status [--engagement SLUG] [--json]
hacvsp sign ratifications|signoff|bundle --engagement SLUG --wallet W [--account NAME]
hacvsp logs N --engagement SLUG
hacvsp doctor | verify | brand | gates | list
hacvsp report --engagement SLUG           # AUDIT_REPORT.md draft
hacvsp repin --engagement SLUG [--commit SHA]  # re-audit at a new commit: earlier verdicts superseded
```

### 5. Server / laptop workflow (overnight runs)

Everything is files under `engagements/<slug>/` (ledger, artifacts, logs):
git is the transport, no daemon. `work/` holds each run's copy of the client's
sources and what a stage kept beside it: it stays on the machine that ran the
stage, and `target/` and `repo/` stay with it.

```
laptop:  git push origin <engagement-branch>
server:  git pull && hacvsp stage 10 --engagement <slug> --detach
server:  hacvsp logs 10 --engagement <slug>        # tail anytime
server:  git add engagements/<slug> && git commit  # evidence
laptop:  git pull && hacvsp status --engagement <slug>
```

### 6. Applicability (engagement.json → applicability)

`proxy_architectures` (UUPS/Transparent/Beacon/Diamond/none) drives Stage 5;
`erc_standards` (or explicit `["NONE"]`) drives Stage 6; `core_contracts`
drives Stage 9 triage; `fuzz_engines` + `echidna_contract` drive Stage 10;
`kontrol_match` + `kontrol_coverage_min_pct` drive Stage 12. Empty lists
fail-closed at intake.

### 7. Key Files

```
SPEC.json                     # ground truth (v0.2.0); changes need the owner's approval
gates.json                    # derived gate matrix (make gates)
docker/pins.env               # pin authority: versions and artifact hashes
stages/NN-*/{RUNBOOK.md,run.sh,gate.py}
tools/{sarif-aggregator,event-audit,access-matrix,layout-diff,attest,ui-dashboard}
templates/workstation/        # contract scaffold (hacvsp init)
engagements/_template/        # intake.md, engagement.json, .env.example
docs/{OPERATIONS,INTERACTION_POINTS,SECRETS,DASHBOARD}.md
```
