# Stage 9 Runbook: Mutation Testing

**Cadence:** RELEASE tier · **Gate:** GO/NO_GO · **Long-running: `hacvsp stage 9 --engagement <slug> --detach`**

**Spec criteria:** _Mutation kill rate meets or exceeds 90%; zero unaddressed live mutants in core accounting logic._

## What the runner does
1. Generates a semantic mutant corpus with Gambit (boolean swaps, comparison swaps, if-interception, `==`↔`>=`, literal mutations, modifier removal, argument swaps…).
2. Sanity baseline: the unmutated harness **must pass**. A red suite makes mutation results meaningless.
3. For each mutant: copy the mutated source over the original (originals backed up byte-for-byte in the pipeline-owned workspace; the target git tree is never used for restore), run the fast test suite (`test/*` minus invariant/fork), record killed/survived, restore.
4. Resumable: `artifacts/mutation-progress.json` survives interruption; re-running continues where it left off.
5. Emits `artifacts/mutation-report.json` (total, killed, survived, kill_rate_pct, core_survivors).

## Operator controls
- `HACVSP_MUTATION_LIMIT` (the shell that runs `hacvsp stage 9`; the run records it): cap mutants for smoke runs. A capped run is `DRY_RUN`
  whatever its rate, and never rolls up to GO.
- `applicability.core_contracts` in `engagement.json`: the kill rate is measured over these.

## Triage (spec-mandated)
Every survivor → either (a) a new test assertion that kills it, or (b) an entry in
`governance/EXCEPTIONS.json` of kind `mutation` whose `finding_id` is the mutant's id and whose
`file` is the mutant's file. The id is a digest of the mutant, so it is the same in every run.
An entry counts only once its ratification is verified. A mutant that times out in a core
contract is triaged the same way.

## Gate evaluation
The gate is `hacvsp.gates.stage_09`. It reads no class and no count that a runner wrote. From
what forge reported on each mutant it classes every mutant itself:

- `killed`: at least one test failed, forge exited non-zero, and every failing test passes on
  the unmutated tree.
- `survived`: every test of the baseline passed on the mutant, and forge exited 0.
- `compile_error` and `timed_out`: never a kill. Neither shows that a test noticed the mutant.
  They are listed, and together they may be no more than half of the core corpus.
- A mutant that fits none of these fails the gate by name.

GO needs all of this: the baseline suite green; every core contract placed by the sealed
build-info and holding a runnable mutant; a kill rate of 90% or more over the core contracts;
every survivor triaged; and the client's checkout clean after the run.

The runner must seal `baseline-results.ndjson`, `mutants.ndjson`, `mutant-results.ndjson` and
`out/build-info/*.json` in the run. The runner on this branch does not do that yet, so a real
run is NO_GO and names what is missing.
