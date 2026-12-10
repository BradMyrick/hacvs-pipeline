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
stage. A file that does not parse is a finding named `parse-error`: no rule ran
on it.

**What it does not see.** It is a linter. On `to.call{value: v}("")` it reports
nothing when the result is assigned, even with a state change right after. Its
`reentrancy` rule fired on `transfer` followed by a state change, and on nothing
else in the captures. It said nothing about an `unchecked` block. Those are
Slither's to find. A finding from Solhint means what its rule says, and no
finding means nothing.

**What the checkout cannot do.** Its `.solhint.json` and its `.solhintignore` are
not read: the runner replaces both. A comment in a source cannot switch a rule
off either, though `solhint-disable` and its forms would: solhint lints a copy
in which those words are broken on their own lines, and nothing else is changed.
`artifacts/solhint-directives.json` says where they are in the checkout, file,
line and text, and holds the SHA-256 of every file as the checkout has it and as
solhint was given it. Read it at triage: a directive on a security rule is
something the client chose to stop seeing. The runner also turns off Solhint's
check for a newer version of itself, so the stage asks nothing of the npm
registry.

## What the runner does
1. Parses scribble annotations (missing annotations are recorded, not failed: the corpus may legitimately be zero on non-annotated repos, flagged at Stage 13 spec audit).
2. Runs Slither (JSON + SARIF + checklist) and Solhint (JSON, with the pipeline's rule set).
3. Aggregates findings across engines; applies `.security-suppressions.json`.

## Suppression governance (spec-mandated schema)
Every suppression entry **must** carry:
```json
{
  "tool": "slither|solhint|trivy|event-audit|mythril|...",
  "finding_id": "reentrancy-eth",
  "file": "src/Vault.sol",
  "line_range": "120-134",
  "git_commit_hash": "<40-char sha>",
  "justification": "...",
  "reviewer": "principal-security-engineer",
  "reviewer_signature": "<cosign sign-blob sig over the canonical entry digest>"
}
```
The aggregator canonicalizes each entry (sorted-key JSON of tool/finding_id/file/line_range/commit), hashes it, and treats `reviewer_signature` as a detached cosign/GPG signature over that digest. Structural validity is enforced here; cryptographic verification runs when `COSIGN_KEY`/`KODR_PUBKEY` is present, and every entry is re-ratified by the expert at Stage 13.

## Gate evaluation
`gate.py` requires: both engine reports present, unsuppressed critical/high/medium `== 0`, zero invalid/unsigned suppression entries.

## Operator notes
- Suppress low/informational freely; anything medium+ needs a signed justification.
- Slither triage: `artifacts/slither-checklist.md` is the markdown triage doc: annotate it during review and archive it in the bundle at Stage 14.
