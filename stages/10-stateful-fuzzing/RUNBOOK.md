# Stage 10 Runbook: Property-Based Testing & Stateful Fuzzing

**Cadence:** RELEASE tier · **Gate:** GO/NO_GO · **Long-running: `hacvsp stage 10 --engagement <slug> --detach`**

**Spec criteria:** _Zero invariant violations after target runs and depth across all active fuzzing engines._

## Engines (declared via `applicability.fuzz_engines`, default all three)
| Engine | Config | Spec targets |
|---|---|---|
| forge invariants | runs: `FOUNDRY_INVARIANT_RUNS=100000`; depth: `--invariant-depth 500` | handler-based stateful invariants |
| Echidna 2.4.0 | `fuzz/echidna.yaml`, `--format json`. It will not run without `crytic-compile` on the PATH. | property functions |
| Medusa 1.5.1 | `fuzz/medusa.json`. Its compilation platforms are `solc` and `crytic-compile`. | parallel stateful fuzzing, optimization |

The scaffold's `fuzz/medusa.json` does not run as it ships: medusa 1.5.1 answers `compilation
platform 'foundry' is unsupported`, and its `targetContracts` is empty.

In Foundry 1.9.0 a campaign's run count is the `invariant.runs` config key. No command-line flag
sets it, and `--fuzz-runs` leaves it at its default of 256 runs. `FOUNDRY_INVARIANT_RUNS` sets
it without touching the project's `foundry.toml`.

`HACVSP_INV_RUNS` / `HACVSP_INV_DEPTH` override via engagement `.env`. A campaign below the
targets is `DRY_RUN`. The gate reports the runs and depth forge made, and a dry run never rolls
up to GO.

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
- `echidna` is refused by name. echidna 2.4.0 will not run without `crytic-compile` on the
  PATH. `docker/hacvsp-tools.Dockerfile` leaves it inside the slither virtualenv and does not
  link it into the path. None of echidna's output has been captured, so there is no reader for
  its report. An intake that declares it is NO_GO.

The runner must seal `invariant-results.ndjson` and `out/build-info/*.json` from a
`forge test --build-info` in the run, and `medusa-report.txt`, the text medusa writes to
stdout. The runner on this branch does not do that yet, so a real
run is NO_GO and names what is missing.
