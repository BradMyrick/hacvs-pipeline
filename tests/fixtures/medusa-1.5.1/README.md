# Real medusa output, captured once

`medusa version 1.5.1`, the version `docker/pins.env` pins, run on the synthetic
contract under `sources/`. The tarball is the one `docker/hacvsp-tools.Dockerfile`
downloads, `medusa-linux-x64.tar.gz` from the `v1.5.1` release, and its sha256
matched `MEDUSA_SHA256` in `docker/pins.env` before anything ran. It compiled with
solc 0.8.38, the pinned compiler. No stage was run to get these files.

## What medusa reports, and what it does not

- **There is no JSON report.** A campaign's result is text on stdout. The log file
  medusa can write holds the same text. Every `*.txt` here is stdout, byte for byte,
  including the colour codes on the first line, which are there even with `--no-color`.
- A test is announced as `[NOT STARTED] <Kind> Test: <Contract>.<signature>`.
  At the end, after `Fuzzer stopped, test results follow below ...`, each has
  `[PASSED]` or `[FAILED]`. `Property Test` and `Assertion Test` are the kinds seen.
- `[FAILED]` lines also appear during the run, when a worker shrinks a counterexample.
  In `fail.txt` there are four: two from shrinking and two from the final block.
- Announced tests are interleaved with `fuzz: elapsed: ...` progress lines.
- The last line is `Test summary: N test(s) passed, M test(s) failed`.
- A campaign that reached its test limit prints
  `Transaction test limit reached, halting now...` before the stop marker. One stopped
  by its clock prints nothing before it.
- Exit status: 0 for a passing campaign, 7 for a failing one, 6 for a configuration
  error. A campaign with nothing to test exits 0 as well.

## Files

| File | What was run | Exit |
|---|---|---|
| `pass.txt` | `EngineProbeSafe`: one property that holds, three functions | 0 |
| `fail.txt` | `EngineProbe`: a property a fuzzer breaks, an assertion it trips | 7 |
| `timeout.txt` | `EngineProbeSafe`, `timeout: 6`, `testLimit: 0` | 0 |
| `nothing-to-test.txt` | `EngineProbeEmpty`: a constant getter and nothing else | 0 |
| `no-targets.txt` | `targetContracts: []` | 6 |
| `as-shipped.txt` | the scaffold's `templates/workstation/fuzz/medusa.json`, unchanged | 6 |
| `config.json` | the config of `pass.txt` | |
| `at-target.txt` | `EngineProbeSafe` through `crytic-compile`, `testLimit` 5000000, `callSequenceLength` 100 | 0 |
| `at-target-config.json` | the config of `at-target.txt`, its absolute target shown as `<project>` | |
| `config-as-shipped.json` | the scaffold's `fuzz/medusa.json` before it set a platform | |

Each run used its own directory: medusa writes its log and corpus next to the
config file. The command was `medusa fuzz --config medusa.json --no-color`.
`config.json` is `medusa init`'s own default with these changes: `workers` 4,
`testLimit` 20000, `timeout` 60, `callSequenceLength` 12, `coverageFormats`
`["lcov"]`, `stopOnFailedTest` false, `useSlither` false, `targetContracts`
`["EngineProbeSafe"]`, and `compilation.platform` `solc` with an absolute target
path (shown here as `<project>`). The other configs differ from it only as the
table says.

`at-target.txt` is the one capture made through `crytic-compile`. crytic-compile logs its
working directory and its own path on line 4. Both are shown as placeholders, `<project>`
and `<crytic-compile>`.

## What these runs settled about medusa 1.5.1

- **The scaffold's config could not run before it set a platform.** `as-shipped.txt`:
  `compilation.platform 'foundry' is unsupported`. With that fixed, an empty
  `targetContracts` fails next (`no-targets.txt`: `specify target contract(s)`). The
  scaffold now sets `crytic-compile`, and its `targetContracts` is for the operator to
  fill. medusa resolves `platformConfig.target` from the config file's directory, so it
  has to name the project root by absolute path. With an empty target, or `.`, from a
  config under `fuzz/`, medusa answers "No source files found in specified build paths".
- **The only compilation platforms are `solc` and `crytic-compile`** (`medusa init`
  names them). `foundry`, `forge` and `standard-json` are refused.
- **The `solc` platform compiles one target file.** The binary contains a single
  solc flag, `--combined-json`, and no setting for remappings or include paths.
- **A campaign with nothing to test passes.** For a contract whose only function is
  a constant getter, medusa made an `Assertion Test` on it, called it 350104 times,
  printed `1 test(s) passed` and exited 0.
