# Stage 11 Runbook: Symbolic Execution and Bounded Model Checking

**Cadence:** RELEASE tier · **Gate:** GO/NO-GO
**Spec criteria:** _All bounded paths proven safe; zero unmitigated bytecode vulnerabilities reported by Mythril/hevm._

## The three engines
1. **solc SMTChecker** (bmc + chc, z3, timeout 120000ms, targets `assert,underflow,overflow,divByZero,balance`).
   The runner on this branch drives it through `FOUNDRY_PROFILE=smt forge build`, with the
   settings in the target's `[profile.smt.model_checker]`.
2. **hevm 0.58.0 (argotorg)** runs the Foundry tests that state a property (`test/proofs/*`,
   functions named `test_Proof*`) for every symbolic input. Failing proofs block, and so does an
   empty corpus: a proof corpus is mandatory on the release tier.
3. **Mythril 0.24.8** (`--execution-timeout 600 --solver-timeout 30000 --strategy bfs`) analyzes
   the bytecode: delegatecall exposure, unprotected selfdestruct, arbitrary send. The runner on
   this branch writes `artifacts/mythril-results.json` and `artifacts/mythril-summary.json`.

## Analysis targets (spec)
Reachable `assert(false)`, arithmetic overflow/underflow in assembly/`unchecked` blocks, taint
confirmation that sensitive storage slots cannot be overwritten by arbitrary call inputs.

## Gate evaluation
The gate is `hacvsp.gates.stage_11`. It reads what each engine wrote, sealed with the run, and
the files it judges are the protocol's own sources as the sealed build-info lists them. The
runner on this branch seals none of that yet: the artifact names are in the evaluator's docstring,
and until the runner writes them the stage is NO_GO.

- **SMTChecker** is read from solc's standard JSON, one protocol source at a time, with the input
  beside the output. The input must carry SPEC's engine and targets, a solver timeout at least
  SPEC's, z3 among the solvers, and no limit on the contracts checked. solc always exits 0, and
  with no solver it still compiles and reports no violation, so the entries that say no analysis
  was possible fail the file. So does a compile error, and so does a run that was killed: it
  leaves nothing but its exit code. So does a run that did not finish: it counts as failed.
  Over all the files at least one verification condition must have been evaluated.
- `forge build` under a model-checker profile is not a way to run the checker for this gate. It
  gives solc every file of the project in one input. On the scaffold it had not finished after
  66 minutes, when it was stopped, and solc then held 61 GB. forge-std's `StdCheats.sol` and
  `StdStorage.sol`, and every file that imports them, are where it does not finish; each
  protocol source on its own took seconds. Each run needs a clock and a memory bound.
- **hevm** is read from its report and from the arguments it was given, which must be
  `hevm test --prefix test_Proof` and nothing else. `z3 --version` must be recorded with exit 0.
  Every function named `test_Proof*` in the build must be announced and judged `[PASS]`, as many
  times as it was announced, and hevm must announce nothing else. A `[FAIL]` blocks. Every
  `[WARNING]` line blocks: it is the only place hevm says it could not finish. A report with no
  line is what hevm writes when nothing matched, and blocks.
- hevm needs the `ast` key in forge's artifacts, which `forge build --ast` writes. Without it hevm
  exits 1 and runs nothing.
- **Mythril** is read from its `-o json` report, one protocol source at a time, and from the
  arguments it was given: SPEC's execution timeout and solver timeout at least, SPEC's strategy,
  the pinned compiler, and the json format. The report must say `success: true`, and the exit
  code must agree with its issues: Mythril exits 1 with an issue and 0 without, and it exits 0
  too when it could not run. Every issue blocks unless a ratified suppression in
  `governance/suppressions.json` names its SWC id, its file and its function or its line.
  SPEC asks for zero unmitigated issues and names no severity, so a Low issue blocks like a
  High one.
- Mythril takes the project's remappings through `--solc-json`, as the path of a settings file.
  It looks for compilers in `/root/.solcx`. The tools image's build copies the pinned solc
  there, and to `/root/.svm/0.8.38/` for forge, and stops unless Mythril's library lists it and
  forge builds with it. Left without one, Mythril downloads a compiler, or reports an empty
  analysis with exit 0.
- A run that did not finish is failed, for the checker as for Mythril. A file Mythril could not
  analyze passes only through an entry of kind `analysis` in `governance/EXCEPTIONS.json` that
  names the tool and the file, and only once that entry is ratified.
