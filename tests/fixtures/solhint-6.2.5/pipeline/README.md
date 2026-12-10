# Captures made with the pipeline's rule set

Every file here is the stdout of one run of solhint 6.2.5 in a project whose
`src/` holds the sources named below. The command is the one in
`stages/03-static-analysis/run.sh`:

```
solhint 'src/**/*.sol' --config <config> --ignore-path /dev/null --disc --formatter json
```

`config.sha256` is the SHA-256 of `stages/03-static-analysis/solhint.json` as the
eight runs beside it found it. `tests/test_stage_03.py` refuses them if that file
changes, so a change to the rule set is followed by a new capture.

| File | `src/` holds | Exit | Findings |
|---|---|---|---|
| `lint-probe.json` | `../sources/src/LintProbe.sol` | 1 | 2 |
| `scaffold-shape.json` | `../sources/src/ScaffoldShape.sol` | 0 | 0 |
| `rule-probe.json` | the six contracts under `../sources/rule-probe/src/` | 1 | 26, one or more for each of the 18 rules |
| `parse-error-beside-others.json` | `Broken.sol`, `WithCtor.sol` and `OldPragma.sol` | 1 | 2 |
| `call-value-forms.json` | `../sources/limits-probe/src/ValueForms.sol` | 1 | 4 |
| `directives-honoured.json` | `../sources/directive-probe/src/Directives.sol`, as it is | 1 | 1 |
| `directives-made-inert.json` | `../sources/directive-probe/rewritten/Directives.sol` | 1 | 6 |
| `glob-probe.json` | the tree below | 1 | 4 |

The tree of `glob-probe.json`: under `src/` the file `Top.sol`, the dot file
`.DotFile.sol`, the directory `.hidden/Dot.sol`, the link `Link.sol` to a file
outside `src/`, and the link `linkdir` to a directory outside it that holds
`Real.sol` and `Nested.sol`. Every `.sol` file is `OldPragma.sol`, so each file
linted gives one finding. Linted: `src/Top.sol`, `src/Link.sol`,
`src/linkdir/Nested.sol` and `src/linkdir/Real.sol`. Not: either dot name.

`rule-probe-default-options.json` is the odd one out. Its run had
`rule-probe-default-options.config.json`, which is the pipeline's rule set with
`compiler-version` and `func-visibility` left as plain `"error"`, so that each
took solhint's default. The two captures differ by one finding: the constructor
on line 7 of `WithCtor.sol`.
