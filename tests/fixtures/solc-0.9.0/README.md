# Real solc 0.9.0 output, captured once

The same sixteen runs as `tests/fixtures/solc-0.8.38`, whose README says what each scenario
shows, made with solc 0.9.0 (`0.9.0+commit.e1c1dafd.Linux.g++`) on 2026-12-15. How is written
for `tests/fixtures/solc-0.8.39` and is the same, with one difference in the inputs and four
in the outputs. `tests/test_captures_by_compiler.py` asserts each of them.

## The inputs

Six of the 0.8.38 inputs say `pragma solidity >=0.8.28 <0.9.0;` and five `^0.8.20;`. solc
0.9.0 compiles none of those, so each of the eleven is kept here as `<name>.in.json`: the
0.8.38 input with the bound widened, to `>=0.8.28 <0.10.0;` and to `>=0.8.20 <0.10.0;`, and
with nothing else changed. `stdmath-all.in.json` is not kept: its pragma already allows
0.9.0, and it was used as it is.

## What differs from 0.8.38

- **The bmc engine is refused.** `solc --help` offers `--model-checker-engine all,chc,none`,
  where 0.8.38 offers `all,bmc,chc,none`. Asked for `bmc`, solc compiles nothing and writes
  one entry, `Invalid model checker engine requested.`, of severity `error` and type
  `JSONError` (`smtprobe-bmc.json`, `smtprobe-bmc-nosolver.json`). The pipeline asks for `chc`.
- **With `all`, nothing of BMC's is written.** 0.8.38 printed the notice that the BMC engine
  is deprecated (3993); 0.9.0 prints no such notice. With no solver on the path, 0.8.38
  reported `BMC analysis was not possible since no SMT solver was found and enabled.`, where
  0.9.0 reports nothing of BMC (`smtprobe-all-nosolver.json`). The CHC entries are the same.
- **An output with nothing to report holds no `errors` array.** `stdmath-all.json` is
  `{"contracts": {...}, "sources": {...}}` and nothing else, where 0.8.38 wrote the notice in
  an `errors` array. The pipeline's reader used to refuse such an output; it reads it now.
- **A violation's byte offsets moved** with the widened pragma: by one character where
  `<0.9.0` became `<0.10.0`, and by nine where `^0.8.20;` became `>=0.8.20 <0.10.0;`. The
  line is the same. This is the capture's doing, not the compiler's.

In `solc --help`, besides the engine: `cvc5` is gone from `--model-checker-solvers`,
`constantCondition` from `--model-checker-targets`, `--model-checker-bmc-loop-iterations` is
gone, and the EVM versions before constantinople from `--evm-version`. The five targets the
pipeline asks for are all still offered.

Everything else reads the same through the pipeline's reader: the violations, the counts
proved safe, the solver's absence, the compiler's own warnings, and the misconfiguration of
a contract that is not there.
