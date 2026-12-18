# Stage 10 Runbook: Property-Based Testing & Stateful Fuzzing

**Cadence:** RELEASE tier · **Gate:** GO/NO_GO · **Long-running: `hacvsp stage 10 --engagement <slug> --detach`**

**Spec criteria:** _Zero invariant violations after target runs and depth across all active fuzzing engines._

## Engines (declared via `applicability.fuzz_engines`, default all three)
| Engine | Config | Spec targets |
|---|---|---|
| forge invariants | runs: `FOUNDRY_INVARIANT_RUNS=100000`; depth: `--invariant-depth 500` | handler-based stateful invariants |
| Echidna 2.4.0 | `fuzz/echidna.yaml`, `--format json`. It needs `crytic-compile` on the PATH. | property functions named `property_...` |
| Medusa 1.5.1 | `fuzz/medusa.json`, which compiles through `crytic-compile`. | parallel stateful fuzzing, property functions named `property_...` |

The scaffold's `fuzz/echidna.yaml` sets property mode and the prefix `property_`, which is also
medusa's, so one set of property functions serves both engines.

`fuzz/medusa.json` names no targets as it ships: list the contracts medusa may fuzz in its
`targetContracts`. The Stage 10 gate refuses an empty list. medusa resolves
`platformConfig.target` from the config file's directory, so the pipeline sets it to the
project root when it runs.


In Foundry 1.9.0 a campaign's run count is the `invariant.runs` config key. No command-line flag
sets it, and `--fuzz-runs` leaves it at its default of 256 runs. `FOUNDRY_INVARIANT_RUNS` sets
it without touching the project's `foundry.toml`.

`HACVSP_INV_RUNS` / `HACVSP_INV_DEPTH` override from the shell that runs `hacvsp stage 10`, and
the run records them. A campaign below the targets is `DRY_RUN`. The gate reports the runs and
depth forge made, and a dry run never rolls up to GO.

## Handler architecture (spec-mandated)
`test/invariant/Handler.sol` provides:
- **ghost variable state trackers** (mirrored totals for conservation checks),
- **ghost actors**: `Admin` and at least two non-privileged users,
- **cross-contract reentrancy-set handlers**: a malicious `ERC777`-style sender and
  `IERC721Receiver`/Uniswap-V3-style receiver hooks that re-enter the target mid-flight.

The scaffold (`templates/workstation/test/invariant/`) ships this architecture with its handlers
and invariants commented out. Wire them for the target.

The gate checks what forge's report can show of this. Trackers, actors and reentrancy sets are
the reviewer's to assess.

## Invariant domains (spec)
Conservation of capital (`totalAssets == liabilities + equity`), solvency under extreme
multi-call sequences, strict access-control invariants.

## Gate evaluation
The gate is `hacvsp.gates.stage_10`.

- `forge` is read from its own JSON. Every test must report Success, at least one must be an
  invariant test, and each invariant test must have made at least the runs and depth that
  `SPEC.json` sets for the forge engine.
- Handlers must have worked. Every function forge lists must have gone through at least once,
  not only reverted. Every handler function a listed contract declares must have been called.
- forge lists only the handlers it was bound to. A contract under the tests whose name says
  handler, that declares handler functions and that forge never called, is named in a warning.
- An engine that ran without being declared is NO_GO. Nothing it found would be judged.
- `medusa` is read from its report text. Every test it announced must have one verdict, none
  may be `[FAILED]` anywhere in the report, its summary line must agree with the verdicts, at
  least one test must be a `Property Test`, and the report must say the test limit was
  reached. A campaign with only assertion tests is NO_GO: that shows no call tripped an
  assertion, not that a stated invariant held.
- `echidna` is read from what `--format json` writes, which is log lines and one JSON object.
  Each test must end `fuzzing`, with no reason and no call sequence. The last log line must
  count the same tests and failures as the JSON. The config must say property mode and the test
  limit the report ran, and the report must say the limit was reached. The JSON's `success` is
  not read as a verdict: echidna writes `true` when a property is falsified, and it exits 0 for
  a campaign stopped by its clock. Assertion mode is NO_GO.
  There the tests are the compiler's inserted checks and carry no name.
- SPEC sets the least number of tests a campaign of echidna or medusa may run, 5000000 for
  each. The gate reads it from SPEC and holds the sealed config to it. A config below it is
  `DRY_RUN`. For medusa the config is sealed as `medusa-config.json`. It must name a
  platform medusa 1.5.1 has and at least one target contract, and every contract the report
  names must be a target.

The runner seals `invariant-results.ndjson` and `out/build-info/*.json` from a
`forge test --build-info` in the run, and for each engine engagement.json declares in
`fuzz_engines` its report with the config it ran with: `medusa-report.txt` with
`medusa-config.json`, and `echidna-report.txt` with `echidna-config.yaml`. A run that
lacks the files of an engine it declared is NO_GO and names them.
