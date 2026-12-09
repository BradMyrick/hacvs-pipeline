# Real Foundry output, captured once

Everything in this directory is output of the pinned toolchain on the synthetic
project under `sources/`. No stage was run to get it. It exists so that gates and
tools are tested against the shapes the tools really write, instead of shapes
written from memory. Two bugs hid for that exact reason: a comparison is
`BinaryOperation` in the AST build-info carries (not `BinaryExpression`), and a
contract's kind is `contractKind` (not `kind`).

| Captured | Tool | Command |
|---|---|---|
| 2026-12-09 | Foundry 1.9.0 (`forge` commit 6056c584), solc 0.8.38 | see below |

Release tarball sha256:
`8d17599b42e3139f1a9c171be3798c4ed8e743ae17b84cc3435e57bf2a51ae99`
(`foundry_v1.9.0_linux_amd64.tar.gz`, from the `v1.9.0` GitHub release).

## Regenerate

```bash
cp -r sources/. <empty-project> && cd <empty-project>
forge build --build-info --force            # out/build-info/<id>.json
forge test --match-path 'test/Counter.t.sol' --json > results-pass.json
forge test --match-path 'test/Skip.t.sol'   --json > results-skipped.json
forge test                                 --json > results-mixed.json
forge test --match-path 'test/nope/*'      --json > results-empty.json
forge coverage --match-path 'test/Counter.t.sol' --report lcov --report-file coverage.lcov
forge inspect Counter storage-layout --json > storage-layout.json
```

## Files

- `build-info.json`: from `out/build-info/<id>.json`. Four things were removed
  from it to keep it small: each contract's `evm` (bytecode), `devdoc`,
  `userdoc` and `metadata`, the text of the `test/` sources, and the two largest
  test ASTs (`Counter.t.sol`, `Skip.t.sol`, 75 KB together). The `src/` AST and
  text, two small test ASTs, the ABIs and `input.settings` are all there.
  Absolute project paths are replaced by `<project>`. It is stored as one line,
  as forge writes it.
- `results-*.json`: `forge test --json` writes one JSON object, keyed by
  `file:Contract`. `test_results` inside is an object keyed by test name. A
  status is `Success`, `Failure` or `Skipped`. Three facts a gate has to know:
  a skipped test leaves the exit code at 0; a run where nothing matches also
  exits 0 and prints `{}`; and the test name keeps its parentheses.
- `coverage.lcov`: one record per source file, with `LF`, `LH`, `BRF`, `BRH`.
- `storage-layout.json`: `uint256[49]` is `t_array(t_uint256)49_storage`.

`src/Counter.sol` is written to exercise the access matrix: a `require` on
`msg.sender`, an `if ... revert` on it, a role check, an internal check
function, a modifier, a `tx.origin` guard, and one function that is public on
purpose. An interface and a library sit beside it. They must not appear in the
matrix.
