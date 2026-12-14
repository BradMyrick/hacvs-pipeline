# Stage 3 Runbook: Spec Linting & Static Analysis

**Cadence:** PR tier · **Gate:** GO/NO-GO
**Spec criteria:** _Zero unsuppressed static warnings; 100% of suppression entries cryptographically signed and structurally valid._

## Objective
Execute static analysis, detect unbounded loops/gas griefing, parse specification annotations, and enforce suppression governance.

## Tools (pinned)
- Scribble 0.7.10: parse/validate inline spec annotations (`/// #if_succ`, `/// #invariant`, …). Instrumented output is also consumed by fuzzing (Stage 10) and proving (Stage 12) corpora.
- Slither 0.11.6: `--json`, `--sarif`, `--checklist` (the checklist seeds expert triage).
- Solhint 6.2.5: JSON output, with the pipeline's rule set in `stages/03-static-analysis/solhint.json`. It runs on Node v26.15.0, which is pinned for it; it needs Node 20 or newer, and the image's own Node is 18.20.4.
- SARIF Aggregator (`tools/sarif-aggregator`): normalizes both engines and enforces suppression governance.

Solhint took Aderyn's place. Cyfrin retired Aderyn on 2026-11-13 and withdrew
its binaries, so the tools image could not be rebuilt.

**What runs.** Solhint's 18 security rules and no style rule, each an error, from
the pipeline's config and never the checkout's. Two of the rules take an option,
and the config states both: `func-visibility` ignores constructors, and
`compiler-version` asks that a file's pragma allow nothing below 0.8.24. So a
file with `pragma solidity ^0.8.20`, `>=0.8.0 <0.9.0`, or none is a finding.
Every capture behind this is in `tests/fixtures/solhint-6.2.5`, with a test on
each. A change to the config fails the tests until they are taken again.

**What it sees.** Only `src/**/*.sol`, where Stage 2 looks for on-chain sources
too: through symbolic links, and past nothing whose name starts with a dot, as
Solhint's own glob walks. A checkout with no `.sol` file under `src/` fails the
stage. A file Solhint cannot parse comes out as the finding `parse-error`, and
the gate holds it like any other.

**What each engine reports.** Solhint is a linter and Slither is the analyzer.
For `to.call{value: v}("")` followed by a state change, read Slither's report.
Solhint's `reentrancy` rule keys on `transfer` and `send`, its
`avoid-low-level-calls` on bare `call`, `delegatecall` and the old `.call.value()()`
form, and it reports `no-unchecked-calls` when the result of a `{value: }` call is
discarded. Slither analyses the arithmetic in an `unchecked` block. A finding from
Solhint means what its rule says.

**The pipeline decides what runs.** Solhint runs with the pipeline's rule set, and
the runner replaces the checkout's own `.solhint.json` and `.solhintignore`. It
lints a copy in which `solhint-disable` and its forms are broken on their own
lines, so a comment in a source leaves the rules as they are, and nothing else in
the copy is changed.
`artifacts/solhint-directives.json` says where they are in the checkout, file,
line and text, and holds the SHA-256 of every file as the checkout has it and as
solhint was given it. Read it at triage: a directive on a security rule is
something the client chose to stop seeing. The runner passes `--disc`, which
turns off Solhint's check for a newer version of itself.

## What the runner does
1. Parses scribble annotations (missing annotations are recorded, not failed: the corpus may legitimately be zero on non-annotated repos, flagged at Stage 13 spec audit).
2. Runs Slither (JSON + SARIF + checklist) and Solhint (JSON, with the pipeline's rule set).
3. Aggregates findings across engines into an informational summary; the Stage 3 gate reads `slither-report.json`, `solhint-report.json`, and `solhint-directives.json` directly and applies ratified suppressions from `governance/suppressions.json`.

## Suppression governance (spec-mandated schema)
Every suppression entry in `governance/suppressions.json` carries:
```json
{
  "tool": "slither|solhint|trivy|event-audit|mythril|solc-smtchecker",
  "finding_id": "reentrancy-eth",
  "file": "src/Vault.sol",
  "line_range": "120-134",
  "commit": "<40-char sha>",
  "justification": "...",
  "reviewer": "brad"
}
```
The auditor ratifies `governance/suppressions.json` and `governance/EXCEPTIONS.json` together with `hacvsp sign ratifications --engagement <slug> --wallet ...` (EIP-712 `HacsvpRatification` verified by `cast 1.9.0` against `review/REVIEWERS.json`). Any entry added or edited afterwards voids the ratification.

## Gate evaluation
`hacvsp.gates.stage_03` parses `slither-report.json`, `solhint-report.json`, and `solhint-directives.json` directly from the sealed run and requires zero unsuppressed critical/high/medium findings and zero invalid or unratified suppressions.

## Operator notes
- Suppress low/informational freely; anything medium+ needs a signed justification.
- Slither triage: `artifacts/slither-checklist.md` is the markdown triage doc: annotate it during review and archive it in the bundle at Stage 14.
