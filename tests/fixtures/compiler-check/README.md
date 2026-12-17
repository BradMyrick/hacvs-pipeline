# Real output of the compiler check's tools, captured once

Captured on 2026-12-15 in the tools image that carries solc 0.8.38, 0.8.39 and 0.9.0, with
no network, on the project of `docker/compiler-check/`: the counter, and `Probe` with its two
planted faults. No stage was run to get these files. `docker/compiler-check/check_outputs.py`
is what the image's build asks of each report, and `tests/test_compiler_check.py` runs it on
these files.

| File | What it is |
|---|---|
| `mythril-<version>-probe.json` | Mythril 0.24.8 with `--solv <version>` on `src/Probe.sol`: exit 1 and two High issues, SWC-101 in `addUnchecked` (line 8) and SWC-106 in `destroy` (line 13). One per compiler, because the creation bytecode in the report is the compiler's. |
| `smtchecker-counter.out.json` | solc `--standard-json` with the model checker on `src/Counter.sol` (the input is `docker/compiler-check/smt_input.py`): one CHC violation, the overflow check of `increment`, at line 15. The three compilers wrote it byte for byte alike, so one copy is kept. |
| `storage-layout.json` | `forge inspect Counter storage-layout --json`: `number` in slot 0. Byte for byte alike for the three compilers. |
| `slither-suicidal.json` | The `suicidal` entry of slither 0.11.6's report on the project: `Probe.destroy()`, High, lines 12 to 14 of `src/Probe.sol`. The whole report is 405 MB and holds 520 detector results. Its `success`, `error` and that one entry are kept as slither wrote them. Alike for the three compilers. |

## What the captures showed

- **Mythril writes the same 47 bytes** (`{"success": true, "error": null, "issues": []}`) for
  the clean counter under 0.8.38 and under 0.9.0, and for an analysis stopped at once
  (`--execution-timeout 0`). Its log is empty at the default level and up to `-v 3`; `-v 4` and
  above write, and the build does not rely on it. A check that accepted a success with no
  issues passed an analysis that did nothing: the first version of the build's check did.
- **Every slither detector result carries `elements`**, 520 of them on this small project.
  That a result has elements says nothing. Only a named finding does.
