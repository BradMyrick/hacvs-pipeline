# Real echidna output, captured once

`Echidna 2.4.0`, the version `docker/pins.env` pins, run on the synthetic
contracts under `sources/`. The tarball is the one `docker/hacvsp-tools.Dockerfile`
downloads, `echidna-2.4.0-x86_64-linux.tar.gz` from the `v2.4.0` release, and its
sha256 matched `ECHIDNA_SHA256` before anything ran. It compiled through
crytic-compile 0.4.2 with solc 0.8.38, the pinned compiler. No stage was run to
get these files.

## What echidna reports, and what it does not

- **It will not run without crytic-compile on the PATH.** `without-crytic-compile.txt`
  is what it says: exit 1, nothing on stdout. That held for a Solidity file with the
  scaffold's config, the same with `--solc-args`, and a directory holding a solc
  combined-JSON export.
- **With `--format json`, stdout is not JSON.** It is a run of log lines, then one
  JSON object, and sometimes a WARNING after it on the same line. After a property is
  falsified, the log holds a block with no timestamp: `Call sequence:` and one line
  per call.
- **The JSON carries no verdict.** `success` is `true` in `property-breaks.txt`, where
  a property was falsified, as it is in every passing capture here.
- **No test carries its name.** Every test is `"name": "name"` with an empty contract.
- A property that holds ends `"status": "fuzzing"`, with `reason` and `transactions`
  null. A falsified one ends `"status": "shrinking"`, with a reason (`ReturnFalse`)
  and a call sequence. Its name is in one log line: `Test echidna_flagIsNeverSeven falsified!`.
- How many tests ran is only in the last log line:
  `[status] tests: <failed>/<tests>, fuzzing: <ran>/<limit>`.
- `verified` and `passed` are status words in the binary. No run here produced one,
  so the gate refuses a report that carries either.

SPEC sets 5000000 as the least number of tests an echidna campaign may run. Only
`scaffold-config.txt` meets it. The captures made with `testLimit: 1000000` are dry runs
for the gate.

## Files

| File | What was run | Exit |
|---|---|---|
| `assertion-as-shipped.txt`, `assertion-config.yaml` | the scaffold's config as it shipped before it set a mode and a prefix, on `EngineProbeSafe` | 0 |
| `scaffold-config.txt` | the scaffold's config as it ships now, on `EngineProbeSafe`, the contract medusa fuzzes | 0 |
| `property-holds.txt`, `property-config.yaml` | property mode on `EngineProbeEchidnaSafe`: one property, which holds | 0 |
| `property-breaks.txt` | property mode on `EngineProbeEchidna`: a property a fuzzer breaks | 1 |
| `property-stopped-by-clock.txt`, `property-stopped-config.yaml` | `EngineProbeEchidnaSafe`, `timeout: 6`, `testLimit: 100000000` | 0 |
| `no-tests.txt`, `no-tests.stderr.txt` | property mode on `EngineProbeEmpty`, which has no property | 1 |

The command was `echidna <file> --contract <Contract> --config echidna.yaml --format json`.
`property-config.yaml` is the scaffold's config with `testMode: property` and
`testLimit: 1000000` in place of the `assertion` mode and `5000000` it shipped with then. The clock-stopped
config has `testLimit: 100000000` and `timeout: 6` instead.

## What these runs settled about echidna 2.4.0

- **Property functions are found by a prefix.** With no `prefix` in the config,
  echidna's default applies and a property must be named `echidna_...`. A contract
  whose properties are named `property_...` then gets `No tests found in ABI` on
  stderr and writes nothing on stdout. The scaffold's config sets `prefix:
  "property_"` now, which is medusa's prefix. `scaffold-config.txt` is that
  config run on `EngineProbeSafe`: one `property_` function, held, 5000000 of
  5000000 tests. With `property_` set, a contract with only `echidna_...`
  properties gets `No tests found in ABI`.
- **The scaffold's config ships assertion mode.** There the five tests of
  `EngineProbeSafe` are the compiler's inserted checks, all named "name".
- **A campaign stopped by its time limit exits 0 and writes `success: true`.**
  The last log line says `fuzzing: 295300/100000000`.
- `tests: 1/2` in a status line counts failures: one of two properties falsified.
