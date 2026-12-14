# Real Foundry output, captured once

Everything in this directory is output of the pinned toolchain on the synthetic
project under `sources/`. No stage was run to get it. It exists so that gates and
tools are tested against the shapes the tools really write, instead of shapes
written from memory. Two bugs hid for that exact reason: a comparison is
`BinaryOperation` in the AST build-info carries (not `BinaryExpression`), and a
contract's kind is `contractKind` (not `kind`).

| Captured | Tool | Command |
|---|---|---|
| 2026-12-09 | Foundry 1.9.0 (`forge` commit 6056c584), solc 0.8.38 | see below |

Release tarball sha256:
`8d17599b42e3139f1a9c171be3798c4ed8e743ae17b84cc3435e57bf2a51ae99`
(`foundry_v1.9.0_linux_amd64.tar.gz`, from the `v1.9.0` GitHub release).

## Regenerate

```bash
cp -r sources/. <empty-project> && cd <empty-project>
forge build --build-info --force            # out/build-info/<id>.json
forge test --match-path 'test/Counter.t.sol' --json > results-pass.json
forge test --match-path 'test/Skip.t.sol'   --json > results-skipped.json
forge test                                 --json > results-mixed.json
forge test --match-path 'test/nope/*'      --json > results-empty.json
forge install foundry-rs/forge-std --no-commit   # in a git repository; gave v1.17.0
forge test --match-contract Invariant    --json > results-invariant.json
forge test --match-contract FuzzTests    --json > results-fuzz.json
# with the handler miscounting on purpose (calls += 2):
forge test --match-contract Invariant    --json > results-invariant-fail.json
forge coverage --match-path 'test/Counter.t.sol' --report lcov --report-file coverage.lcov
forge inspect Counter storage-layout --json > storage-layout.json
# the run count of a campaign is the invariant.runs config key. No flag sets it:
FOUNDRY_INVARIANT_RUNS=1000  forge test --match-contract InvariantTest --json > results-invariant-1000.json
FOUNDRY_INVARIANT_RUNS=100000 forge test --match-contract InvariantTest --build-info --json > results-invariant-100000.json   # 341 s, 10 workers
forge test --match-contract InvariantTest --fuzz-runs 100000 --json > results-fuzz-runs-100000.json   # still 256 runs
forge test --match-contract Handler --json > results-two-handlers.json
forge test --match-contract CounterTest --mutate --json > results-mutate.json
forge build --build-info --force            # out/build-info/<id>.json, for build-info-handlers.json
forge test --match-contract InvariantTest --json > /dev/null   # no --build-info: out/build-info/<id>.json is the stub
```

## Files

- `build-info.json`: from `out/build-info/<id>.json`. Four things were removed
  from it to keep it small: each contract's `evm` (bytecode), `devdoc`,
  `userdoc` and `metadata`, the text of the `test/` sources, and the two largest
  test ASTs (`Counter.t.sol`, `Skip.t.sol`, 75 KB together). The `src/` AST and
  text, two small test ASTs, the ABIs and `input.settings` are all there.
  Absolute project paths are replaced by `<project>`. It is stored as one line,
  as forge writes it.
- `build-info-invariant.json`: a second build-info, after `forge install`, trimmed to
  one source: `test/invariant/Invariant.t.sol`, with its handler. The Stage 10 gate
  uses it to list a handler's functions.
- `results-*.json`: `forge test --json` writes one JSON object, keyed by
  `file:Contract`. `test_results` inside is an object keyed by test name. A
  status is `Success`, `Failure` or `Skipped`. Three facts a gate has to know:
  a skipped test leaves the exit code at 0; a run where nothing matches also
  exits 0 and prints `{}`; and the test name keeps its parentheses.
- `coverage.lcov`: one record per source file, with `LF`, `LH`, `BRF`, `BRH`.
- `storage-layout.json`: `uint256[49]` is `t_array(t_uint256)49_storage`.
- `results-invariant.json`: two invariant tests. The passing one carries
  `kind: {"Invariant": {"runs": 256, "calls": 128000, "reverts": 0, "workers": 1,
  "metrics": {"test/invariant/Invariant.t.sol:Handler.doIncrement": {"calls": 128000,
  "reverts": 0, "discards": 0}}, ...}}`. So runs, calls and per-handler activity are
  in forge's own report. The other test, `InvariantHolds`, has no handler and forge
  fails it: "No contracts to fuzz", runs 0.
- `results-invariant-fail.json`: the same two tests with the handler miscounting. The
  broken invariant reports Failure after 1 run and 1 call.
- `results-fuzz.json`: a fuzz test. Its `kind` is `{"Fuzz": {"first_case": ..., "runs": 17,
  "mean_gas": ..., "median_gas": ..., "failed_corpus_replays": 0}}`.
- `results-invariant-1000.json`: one campaign of 1000 runs, 500000 calls. Same test
  as `results-invariant.json`, with `FOUNDRY_INVARIANT_RUNS=1000`.
- `results-invariant-100000.json`: the same campaign at the target SPEC sets for Stage
  10: 100000 runs, 50000000 calls, 0 reverts, `Handler.doIncrement` called 50000000
  times. The Stage 10 fixture is this file, not a rescaled copy of a shorter one.
- `results-fuzz-runs-100000.json`: launched with `--fuzz-runs 100000`. forge reports
  256 runs. That flag does not set a campaign's run count.
- `results-two-handlers.json`: two campaigns over `test/handlers/Handlers.t.sol`.
  `TwoHandlers` binds `HandlerA` and `HandlerB`. `HandlerA.doSetNumber` was called
  42588 times and reverted every time (`calls: 42588, reverts: 42588`): called, never
  gone through. `UnwiredHandler` builds `HandlerB` and never binds it, and `HandlerB`
  is not in that campaign's `metrics` at all. forge lists only the handlers it is
  bound to.
- `results-mutate.json`: `forge test --mutate --json`. forge's own mutation report is
  `{"summary": {"total", "killed", "survived", "invalid", "skipped", "timed_out",
  "mutation_score", "duration_secs"}, "survived_mutants": {"<file>": [{"line",
  "column", "original", "mutant"}]}}`. On `src/Counter.sol` against the Counter
  tests: 77 mutants, 6 killed, 71 survived. Killed mutants are a count, not records.
  `mutation_score` is killed over total, so an invalid or timed-out mutant counts
  against the score.
- `build-info-handlers.json`: a build-info after `forge build --build-info --force`,
  trimmed to one source, `test/handlers/Handlers.t.sol`. It holds `HandlerA`,
  `HandlerB`, `TwoHandlers` and `UnwiredHandler`.
- `build-info-stub.json`: what `forge test` writes into `out/build-info/` when it runs
  without `--build-info`. It has `id`, `language` and `source_id_to_path`, and no
  `input`, no `output` and no AST. A reader that takes a file's presence as proof of
  an AST is fooled by it.
- `build-info-proofs-holds.json`, `build-info-proofs-two.json`: two builds after
  `forge build --build-info --force`, for the Stage 11 gate. The project has no
  dependency, so nothing was trimmed: 18 KB and 26 KB. The first holds
  `src/CleanProbe.sol` and `test/proofs/HoldsProbe.t.sol`, whose `HoldsProbe` declares
  `test_Proof_setThenRead`. The second adds `test/proofs/BreaksProbe.t.sol`, whose
  `BreaksProbe` declares `test_Proof_staysBelow100`. The mount path is shown as
  `<project>`. The same proof files in the form that inherits forge-std's `Test` are
  under `tests/fixtures/hevm-0.58.0/sources/`. With that dependency a build-info is
  16.5 MB, because forge 1.9.0 writes the full AST of every source into it, with
  `--build-info` alone as with `--ast`.
- `build-info-probes.json`: a build of a project with no dependency and no tests, whose
  `src/` holds `CleanProbe.sol`, `SmtProbe.sol` and `MythProbe.sol`, the synthetic
  sources under `tests/fixtures/solc-0.8.38/sources/`. The Stage 11 gate uses it to
  judge a source with violations in it. Nothing was trimmed. The mount path is shown
  as `<project>`.

In `results-invariant-1000.json`, `results-invariant-100000.json`,
`results-fuzz-runs-100000.json` and `results-two-handlers.json` the `traces` field of
each test is emptied. It held deployment traces, 344 KB to 693 KB per file, and no
gate or tool reads it. Nothing else was changed. The captures before trimming were
640652, 640665, 640648 and 737046 bytes.

## What these captures settled about forge 1.9.0

- Every test in `forge test --json` carries a `kind` with one key: `Unit`, `Fuzz` or
  `Invariant`. A skipped test carries `kind: {"Unit": {"gas": 0}}`.
- `--invariant-depth` sets the calls in a run. The run count is the `invariant.runs`
  config key, default 256, with no command-line flag. `--fuzz-runs` leaves it alone.
  `FOUNDRY_INVARIANT_RUNS` sets it without touching the project's `foundry.toml`.
  `calls` is runs times depth in the default fixed depth mode.
- An invariant test with no handler fails ("No contracts to fuzz", runs 0).
- `forge build --force` clears `out/`, `out/build-info/` included, so a forced build
  with `--build-info` leaves one complete file there. A later `forge test` without
  `--build-info` adds a stub beside it.
- With `--match-contract` or `--match-path`, forge compiles the sources the matched
  tests need, and the build-info holds those.

`test/invariant/Invariant.t.sol` binds its handler with forge-std's
`targetContract(handler)`, which in v1.17.0 records the target in the test contract
and calls no cheatcode. A hand-written `Vm` interface that calls the
`targetContract(address)` cheatcode directly fails on this forge with "unknown
cheatcode". Use forge-std's.

`src/Counter.sol` is written to exercise the access matrix: a `require` on
`msg.sender`, an `if ... revert` on it, a role check, an internal check
function, a modifier, a `tx.origin` guard, and one function that is public on
purpose. An interface and a library sit beside it. They must not appear in the
matrix.
