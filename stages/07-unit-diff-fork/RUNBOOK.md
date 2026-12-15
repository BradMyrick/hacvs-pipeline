# Stage 7 Runbook: Concrete Unit, Differential & Fork Testing

**Cadence:** PR tier · **Gate:** GO/NO-GO
**Spec criteria:** _All unit, differential, and fork tests pass; coverage meets >= 95% threshold with all gap justifications ratified._

## Objective
Verify concrete behavior across unit, differential (reference-model comparison), and mainnet-fork suites, and enforce >= 95% line and branch coverage over protocol sources.

## What the runner does
1. `forge test --json` for the unit suite -> `unit-results.ndjson`. The suite runs once. `unit-results.txt` is written from that JSON for reading (`summarize.py`); the gate reads the JSON.
2. Differential suite (`test/differential/*`) -> `differential-results.ndjson` when present.
3. Fork suite (`test/fork/*`) -> `fork-results.ndjson` against `HACVSP_FORK_RPC` from the engagement `.env` (0600) when present.
4. Writes `suites.json` recording which suites ran.
5. `forge coverage --report lcov` -> `coverage.lcov`.

## Coverage exceptions
Any function excused from the 95% line/branch threshold is recorded as a `coverage` entry in `governance/EXCEPTIONS.json` and ratified with `hacvsp sign ratifications`.

## Gate evaluation
`hacvsp.gates.stage_07` parses forge's JSON directly (requiring all `Success` and zero `Skipped`) and recomputes line and branch coverage from `coverage.lcov` over protocol sources.

## Known toolchain interaction: via_ir + vm.warp

solc's Yul optimizer rematerializes `block.timestamp` at use sites (valid for
real transactions since timestamp is tx-stable, invalid across `vm.warp`). A test
that captures `uint256 t0 = block.timestamp;` and reads `t0` after a warp gets
the POST-warp value under `via_ir = true`. Contracts' emitted/storage behavior
is unaffected. Rule: in tests, capture time with `vm.getBlockTimestamp()`.
