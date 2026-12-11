# Real Mythril output, captured once

`Mythril 0.24.8`, the version `docker/pins.env` pins, run as `myth analyze` on the
synthetic sources under `sources/`, in the tools image with solc 0.8.38. No stage was
run to get these files. Every run used `-o json`, Mythril's report with a location for
each issue.

## What Mythril reports, and what it does not

- **The report is one JSON object: `success`, `error` and `issues`.** A clean contract
  is `{"error": null, "issues": [], "success": true}`, 47 bytes.
- **It exits 1 when the report holds an issue and 0 when it holds none.** It also
  exits 0 when it could not run: the report then says `success: false` and carries
  the error. So `issues: []` with exit 0 is a clean contract, a file that does not
  compile, a file whose import cannot be resolved, and a Mythril that never started,
  alike.
- **This report says nothing about how far the analysis went.** The same contract with
  `--solver-timeout 1`, and again with `--execution-timeout 0`, wrote the same 47
  bytes as a full run of a clean contract. With `--execution-timeout 15` on
  `sources/MythProbe.sol` it stopped early and still listed 7 issues. The invocation
  carries the settings, so a gate reads that beside the report.
- **An issue has** `swc-id` (a number, without its `SWC-` prefix), `severity` (High,
  Medium or Low), `contract`, `function`, `filename` and `lineno`. The lines are
  right: `selfdestruct(to)` on line 25 of `sources/MythProbe.sol`.
- **The other JSON format, `jsonv2`, tells more about the run and less about an
  issue.** It has a coverage series and the time the analysis took, and each issue
  has a bytecode offset where this one has the file and the line. It hides its errors
  too: `jsonv2-no-compiler.txt` and `jsonv2-hidden-error.txt` are two reports that
  say `issues: []` with the error under `meta.logs`.
- A run killed by a clock writes no report: `killed.txt` is its whole stdout, and
  `killed.err` what the shell printed.

## What these runs settled about running it

- **The tools image has no compiler where Mythril looks.** `/root/.solcx` is empty.
  `myth analyze --solv 0.8.38` then asks `solc-bin.ethereum.org/linux-amd64/list.json`,
  a name that resolves nowhere, and prints `jsonv2-no-compiler.txt` with exit 0.
  Copying the image's own `/usr/local/bin/solc` to `/root/.solcx/solc-v0.8.38` is
  what made these runs possible. The image's Dockerfile does that copy now, and its
  build stops unless Mythril's py-solc-x lists the version.
- **`--solc-args` cannot carry remappings.** Mythril puts them on solc's command line,
  and solc 0.8.38 refuses that in standard JSON mode. `--solc-json` takes the path of
  a file with the settings, `{"remappings": [...]}`. Given the JSON text itself, it
  says `Input file not found` (`solc-json-as-text.json`).
- `sources/ProofProbe.t.sol`, which imports `forge-std/Test.sol`, analyzed clean in
  31 s once the remapping came that way (`forge-std-import.json`), and errored in 2 s
  without it (`unresolved-import.json`).
- pip lists `z3-solver 4.12.5.0` among its packages. Whether it uses that or the z3 on
  the path was not measured: the run meant to take z3 away kept `/usr/local/bin`, where
  the image links it.
- With the runner's flags the probe took 158 s; the clean contract, 4 to 6 s.

## Files

| File | What was run | Exit |
|---|---|---|
| `clean.json` | the scaffold's `Counter.sol` | 0 |
| `clean-probe.json` | `sources/CleanProbe.sol`, with SPEC's timeouts (600 s, 30000 ms) | 0 |
| `forge-std-import.json` | `sources/ProofProbe.t.sol`, `--solc-json remappings.json` | 0 |
| `probe.json` | `sources/MythProbe.sol`: 3 High, 2 Medium, 2 Low | 1 |
| `parse-error.json` | `sources/Broken.sol` | 0 |
| `unresolved-import.json` | `sources/ProofProbe.t.sol`, no remapping given | 0 |
| `solc-json-as-text.json` | the same, `--solc-json` given the JSON as text | 0 |
| `killed.txt`, `killed.err` | `sources/MythProbe.sol` under `timeout -s KILL 40` | 137 |
| `jsonv2-no-compiler.txt` | `Counter.sol` through `-o jsonv2`, before the compiler was registered | 0 |
| `jsonv2-hidden-error.txt` | `MythProbe.sol` through `-o jsonv2`, `--solc-json` given the JSON as text | 0 |
| `version.txt` | `myth version`, and the packages it depends on | |

Each `.json` and each `jsonv2-*.txt` is stdout, byte for byte. The other flags were
the runner's: `--solv 0.8.38 --execution-timeout 420 --solver-timeout 30000 --strategy
bfs`, except for `clean-probe.json`, whose execution timeout was SPEC's.
