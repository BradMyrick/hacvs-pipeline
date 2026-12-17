# Stage 4 Runbook: Event Completeness & Indexing Verification

**Cadence:** PR tier · **Gate:** GO/NO-GO
**Spec criteria:** _Zero missing events on state-modifying functions; all primary entity identifiers correctly indexed._

## Objective
Verify that all critical state mutations emit strongly typed events with appropriate indexed topics for monitoring, subgraphs, and incident triage.

## Tools
- **Event Audit Engine** (`tools/event-audit`, stdlib Python over foundry build-info ASTs): extracts the state-mutation graph and verifies a matching event emission for every critical mutation.
- **AiWrangler** (0.1.7): the agent's check gate while it works on this stage's findings. `wrangler_plan` before it writes triage text, `wrangler_check` before it calls the work done, and `wrangler_ack` when a check asks for human review, which the owner confirms. Today it reads this repository's corpus. An engagement's own corpus is PR 4.
- Slither: cross-check with its event detectors (recorded to `artifacts/slither-events.json`).

## Spec rules encoded
1. Every mutation of a **critical-category** state variable (ownership, roles/access, fees, pause, balances, core protocol parameters) inside a public/external function must emit at least one event in that function.
2. Events touching critical categories must have at least one `indexed` parameter of an actor/target identity type (address/bytes32/uint id).
3. Mutations performed directly via `emit` ordering (checks-effects-events before external interaction) are reviewed by Slither's reentrancy detectors in Stage 3; this stage verifies *presence*, Stage 3 verifies *ordering*.

## Critical-category heuristics
Name/type-based, overridable per engagement in `engagement.json → event_audit.categories`:
`owner|admin|role|authority` → ownership; `fee|rate|bps` → fees; `paused|guard` → pause; `balance|deposit|share|debt|collateral` → balances; `price|oracle|limit|cap` → parameters.

## Suppressions
`{tool: "event-audit", finding_id: "missing-event"|"unindexed-event", file, function, commit, justification, reviewer}` in `governance/suppressions.json`, ratified with `hacvsp sign ratifications`.

## Gate evaluation
`hacvsp.gates.stage_04` recounts directly from the unfiltered `EVENT_EMISSION_AUDIT.json` sealed by the run and requires zero unsuppressed missing-event failures and zero unsuppressed indexing warnings.

The run also seals `TRIAGE_HANDOFF.json`, the record of what the audit handed to triage, one id a finding: `missing-event:<file>::<function>`, and `unindexed-event:<file>::<function>:<event>` for an event without an indexed identity topic. `lib/hacvsp/handoff.py` writes the record in the runner and derives it again in the gate: the record is required, must equal the audit's findings, and must name this engagement's inbox. `hacvsp findings --engagement <slug>` lists them from the latest run's record. A run recorded before the record existed is NO_GO until Stage 4 runs again.
