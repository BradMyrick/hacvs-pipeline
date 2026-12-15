# Real solc 0.8.39 output, captured once

The same sixteen runs as `tests/fixtures/solc-0.8.38`, whose README says what each scenario
shows, made with solc 0.8.39 (`0.8.39+commit.ce47f2c8.Linux.g++`) on 2026-12-15. The inputs
are the 0.8.38 ones, used as they are: their pragmas stop at 0.9.0, which 0.8.39 satisfies.
Nothing in the outputs differs from 0.8.38's, and `tests/test_captures_by_compiler.py` holds
the pipeline's reader to the same reading of each.

## How it was made

In the tools image `docker/pins.env` names, with no network, in an empty directory:

    /root/.svm/<version>/solc-<version> --standard-json < ../solc-0.8.38/<name>.in.json > <name>.json

for every `.in.json` of the 0.8.38 set. The three no-solver runs were made the same way with
`PATH=/usr/bin:/bin`, so that z3 is not found: `smtprobe-nosolver.json` from the `chc` input,
`smtprobe-bmc-nosolver.json` from the `bmc` input and `smtprobe-all-nosolver.json` from the
`all` input. `smtprobe-eld.json` is the `chc` input with `solvers: ["eld"]`.
`solc-help.txt` is `solc --help`, cut to each line that names the model checker with the
three lines after it. `version.txt` is `solc --version` and `z3 --version`. Every run exited
0. No stage was run.

The same procedure was run with 0.8.38 as a control, and `tests/fixtures/solc-0.8.38` now
holds what it wrote: twelve of its files came out byte for byte as the committed ones.
