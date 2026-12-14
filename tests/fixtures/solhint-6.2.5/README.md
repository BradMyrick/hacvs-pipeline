# Real Solhint output, captured once

`solhint 6.2.5`, the version `docker/pins.env` pins, run on the synthetic
contracts under `sources/`. The npm package `solhint@6.2.5`, published
2026-10-08. Its tarball's SHA-256 is
`1cf4d8f03a5600e171fad6147e603ddd5672f3763abacdc8f2412dea40ab435e`. In the tools
image it is installed by `npm ci` from the lock in `docker/solhint/`, which
names its 95 packages and the hash of each. It ran on Node 26.15.0, the version
the tools image pins, in the image's own layout: under its own prefix and
started by the launcher its Dockerfile writes. No stage was run to get these
files.

Solhint took Aderyn's place in Stage 3. Cyfrin retired Aderyn on 2026-11-13 and
withdrew its release binaries, so the tools image could not be built.

## What Solhint reports, and what it does not

- **`--formatter json` is a list of findings.** Each carries `line`, `column`,
  `severity`, `message`, `ruleId` and `filePath`, relative to the project, and
  `fix`, which is null for a rule with an autofix and absent for one without.
- **When there is at least one finding, a summary object sits at the end of the
  list**, with a `conclusion` and nothing else: `{"conclusion": "30 problem/s (30
  warning/s)"}`. A clean run is `[]`, with no summary.
- **It exits 0 with warnings on board.** Errors and a file that does not parse
  make it exit 1. A path with no files exits 255 and prints "No files to lint!".
- **A file that does not parse is one finding**, with severity `Error`, a
  message starting "Parse error", a `filePath` and a `line`, and **no `ruleId`**.
  None of the rules ran on that file. The other files are still linted, and the
  summary counts it. The pipeline records it under the check `parse-error`, a
  name it supplies because solhint gives it none.
- **Its SARIF form writes `file://` URIs with absolute machine paths**, so two
  machines would not produce the same file. The pipeline seals the JSON.
  `recommended.sarif` is kept for the record, with the machine path shown as
  `<project>`.
- **It is a linter, and three of its limits matter to an audit.**
  - On `to.call{value: v}("")`, the way current Solidity sends value with a call,
    it reports nothing when the result is assigned, with a state change right
    after. `avoid-low-level-calls` fires on bare `call` and `delegatecall` and on
    the old `.call.value()()` form. `call-value-forms.json` is that run.
  - Its `reentrancy` rule fired on `transfer` followed by a state change
    (`rule-probe.json`, `Calls.sol:32`) and on nothing in `LintProbe.sol`.
  - On `LintProbe.sol` it said nothing about the `unchecked` block.
  Those are Slither's to find. Solhint is the second engine, not the analyzer.
- **It writes nothing into the project directory**, with or without findings.

## What a checkout can do to a run

Each of these was run on the real binary with the pipeline's rule set.

- **Its own `.solhint.json` is not read** when `--config` is given.
- **Its `.solhintignore` is read.** With `src/Top.sol` in it, both findings in
  that file were gone, and the report did not say so. `--ignore-path` replaces
  the file: the runner passes `/dev/null`.
- **A comment in a source switches rules off**: `solhint-disable`,
  `solhint-disable-line`, `solhint-disable-next-line`,
  `solhint-disable-previous-line` and `solhint-enable`. No flag turns that off.
  `Directives.sol` holds one of each. As the checkout spells it, one finding
  (`directives-honoured.json`). With those comments made inert, six
  (`directives-made-inert.json`). So the runner lints a copy:
  `stages/03-static-analysis/solhint_copy.py` breaks the two words in the copy,
  on the same lines, and writes where they are in the checkout. The rewritten
  copy and the record beside the source are that script's own output.
- **`src/**/*.sol` follows symbolic links and skips dot names.** Through
  `src/linkdir` and `src/Link.sol` three files came in; `src/.hidden/Dot.sol`
  and `src/.DotFile.sol` did not. `glob-probe.json` is that run, on the tree
  the test of that script builds. The copy holds the same files.
- **It asks the npm registry whether a newer solhint exists, when its output is
  a terminal.** With output to a file, as in a stage, it made no request.
  `--disc` turns the check off in both cases. The runner passes it.
- **With `--cache` it writes a cache under the project's `node_modules`.** The
  runner never passes it.

## The rule catalogue

`rules-by-category.json` is read from the installed package by `catalogue.cjs`:
`node catalogue.cjs <path to the solhint package>`. It is not typed from memory.

- 68 rules: security 18, best-practices 16, naming 14, gas-consumption 10,
  miscellaneous 5, order 4, deprecations 1. None is deprecated.
- `solhint:recommended` switches on 49. Of the security rules only
  `not-rely-on-time` is off there.
- **Two security rules take an option.** Left alone, each takes a default that
  does not fit code the pipeline compiles:
  - `func-visibility` has `ignoreConstructors`, false by default. Then every
    constructor is an error. The rule's own note says the option "is required to
    be true for Solidity >=0.7.0", and the pipeline compiles with 0.8.38.
  - `compiler-version` has a semver requirement, `^0.8.24` by default. A file is
    an error when the lowest version its pragma allows does not satisfy it, or
    when it has no pragma.

The pipeline's rule set is `stages/03-static-analysis/solhint.json`: the 18
security rules, each an error, with both options written out.

## Files

| File | What was run | Exit | Read by |
|---|---|---|---|
| `recommended.json` | `solhint:recommended`, on `LintProbe.sol`: 30 warnings | 0 | `test_findings_are_counted_from_the_list_and_never_from_the_exit_code`, `test_a_missing_empty_or_lying_report_is_refused` |
| `recommended.sarif` | the same run, `--formatter sarif` | 0 | `test_the_sarif_form_names_files_by_machine_path` |
| `tx-origin-as-error.json` | the recommended set, `avoid-tx-origin` as error | 1 | `test_an_error_is_high_and_a_warning_is_medium` |
| `clean.json` | `CleanProbe.sol`, `use-natspec` off | 0 | `test_a_clean_run_is_an_empty_list` |
| `parse-error.json` | `Broken.sol`: `contract Broken {`, then end of file | 1 | `test_a_file_that_does_not_parse_is_a_finding_and_not_a_clean_run` |
| `no-files.txt` | a path that matches no file: stderr | 255 | `test_a_run_with_no_file_to_lint_says_so_and_writes_no_report` |
| `version.txt` | `solhint --version` | 0 | `test_the_catalogue_is_of_the_version_that_is_pinned` |
| `rules-by-category.json` | `catalogue.cjs` on the installed package | 0 | the `RuleSet` tests |
| `pipeline/` | the pipeline's rule set: see `pipeline/README.md` | | |

The tests named are in `tools/sarif-aggregator/test_sarif_aggregator.py` and
`tests/test_stage_03.py`. The five captures at the top were made with the configs
under `sources/`: `.solhint.json` is the recommended set, and
`solhint-tx-origin-error.json` and `solhint-no-natspec.json` are variants of it.
The command was `solhint '<glob>' --config <config> --formatter json`, run in a
project whose `src/` holds the one file named. The command of every other capture
is in `pipeline/README.md`.

The sources are under `sources/src/`: `LintProbe.sol` has style faults and the
patterns a security analyzer looks for, `ScaffoldShape.sol` has the scaffold's
pragma range, a mapping and one function, and `CleanProbe.sol` has nothing to
flag. `Broken.sol` does not parse. `sources/rule-probe/src/` has a file for each
group of rules, and `sources/limits-probe/src/ValueForms.sol` is the run that
shows what they miss. `sources/directive-probe/` is `Directives.sol`, the copy of
it the runner would lint, and the record the runner would write.

Taking the captures again: run the command on the sources named, in a project of
their own, and compare byte for byte. On Node 26.13.1 and on 26.15.0 every JSON
capture came out identical, and so did all twelve when the Solhint of the tools
image built on 2026-12-11 took them again.
