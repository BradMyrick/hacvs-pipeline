# One project built by forge 1.9.0 with each carried compiler, captured once

`0.8.38/`, `0.8.39/` and `0.9.0/` each hold `build-info.json` and `storage-layout.json` of
the same five files, built by forge 1.9.0 with that compiler on 2026-12-15, in the tools
image `docker/pins.env` names, with no network. The files are those of
`tests/fixtures/forge-1.9.0/sources/` that need no forge-std: `src/Counter.sol`,
`test/Counter.t.sol`, `test/Fail.t.sol`, `test/Skip.t.sol` and `test/compliance/ERC20.t.sol`,
with the `foundry.toml` beside them.

`tests/fixtures/forge-1.9.0/build-info.json` was captured on 2026-12-09 with solc 0.8.38,
from three of these files, and stays as it is: the gates' fixtures are built on it. This
directory exists for a comparison, so its three build-infos were made one way, with 0.8.38
as the baseline.

## How it was made

For each compiler: a copy of the five files and of the `foundry.toml`, its `solc_version`
set to the compiler, and for 0.9.0 `pragma solidity >=0.8.28 <0.9.0;` widened to `<0.10.0;`
in each source. Then

    forge build --build-info --force                        # out/build-info/<id>.json, one file
    forge inspect Counter storage-layout --json > storage-layout.json

## What it showed

Nothing differs between the compilers that a reader of the pipeline sees.
`tests/test_captures_by_compiler.py` holds:

- the access matrix (`tools/access-matrix`) to the same nine rows from each build-info;
- the event audit (`tools/event-audit`) to the same report from each;
- the three storage layouts to be alike, and `tools/layout-diff` to find no collision and
  no gap between any two.
