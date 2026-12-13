# Real Slither output, captured once

`slither 0.11.6`, the version `docker/pins.env` pins, run inside `hacvsp-tools:0.1.0`
with `--network none` on synthetic Solidity 0.8.38 Foundry projects. Container mount
paths under `/cap/work/` are written as `<project>/` in the JSON files.

## What Slither 0.11.6 writes

- **Top-level JSON shape:** `{"success": true, "error": null, "results": ...}`.
- **Clean run (`clean.json`, exit 0):** `results` is `{}` with no `detectors` key.
- **Run with findings (`findings.json`, exit 255):** `results` holds `detectors`, a list
  of finding objects. Each carries `check`, `impact`, `confidence`, `description`, `id`,
  and `elements`. Slither 0.11.6 exits 255 (`sys.exit(-1)`) whenever any detector fires,
  and 0 when none fire.
- **Impacts (`DetectorClassification` in Slither 0.11.6):** `High`, `Medium`, `Low`,
  `Informational`, `Optimization` (and `Multi` in legacy aggregator mappings).
- **Compile error or empty project (exit 1):** Slither exits 1 with a Python traceback on
  stderr and writes no `--json` report file.

## What a checkout can do to a run

- **`slither.config.json` in the checkout:** Slither reads `slither.config.json` from the
  working directory by default. Setting all `exclude_*` flags to `true` yields exit 0 and
  `{"success": true, "error": null, "results": {}}` (`checkout-config-silenced.json`).
  Passing `--config-file` with an empty JSON object `{}` overrides the checkout file and
  restores all 7 findings.
- **Inline comments (`// slither-disable-next-line <check>`):** Slither hides matching
  detectors by default (`inline-disable-default.json` drops `tx-origin`, leaving 6
  findings). Passing `--show-ignored-findings` includes them again
  (`inline-disable-shown.json`, all 7 findings).

## Files

| File | Synthetic case | Exit | Detectors |
| --- | --- | --- | --- |
| `version.txt` | `slither --version` | 0 | `0.11.6` |
| `clean.json` | `src/Clean.sol` (single setter) | 0 | 0 (`results: {}`) |
| `findings.json` | `src/Flawed.sol` (withdraw + tx.origin sweep) | 255 | 7 (2 High, 1 Medium, 1 Low, 2 Informational, 1 Optimization) |
| `inline-disable-default.json` | `Flawed.sol` with `// slither-disable-next-line tx-origin` | 255 | 6 (`tx-origin` hidden) |
| `inline-disable-shown.json` | same file with `--show-ignored-findings` | 255 | 7 (`tx-origin` restored) |
| `checkout-config-silenced.json` | `Flawed.sol` beside a checkout `slither.config.json` excluding all impacts | 0 | 0 (`results: {}`) |
