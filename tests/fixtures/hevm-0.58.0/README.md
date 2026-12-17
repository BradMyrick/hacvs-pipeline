# Real hevm output, captured once

`hevm 0.58.0`, the version `docker/pins.env` pins, run on the synthetic proof
corpora under `sources/`, in the tools image with forge 1.9.0, solc 0.8.38 and z3
5.5.0, all pinned. Every command was `hevm test --prefix test_Proof` unless the
table says otherwise. No stage was run to get these files.

## What hevm reports, and what it does not

- **The report is text on stdout.** Each line that carries a status has ANSI colour
  codes, with or without a terminal. `Checking` and `[RUNNING]` start at column 0.
  `[PASS]`, `[FAIL]` and `[WARNING]` are indented by three spaces.
- **A test is announced** as `[RUNNING] <name>(<args>)` and judged as `[PASS] <name>`
  or `[FAIL] <name>`, by bare name. Before it, `Checking N function(s) in contract
  <file>:<Contract>` counts the functions of one contract without naming them. There
  is one `Checking` line for each contract that has a test.
- **A failing test has a counterexample above its verdict:** `Counterexample:
  [validated]`, `calldata: test_...(128)`, `result: Revert: 0x...`.
- **`[PASS]` on its own is not evidence that the solver worked.** In
  `solver-missing.txt` the solver named, cvc5, is not in the image. The test that can
  fail prints `[FAIL]` and a warning. The test that holds prints `[PASS]` and nothing
  else.
- **A run that could not finish says so only in `[WARNING]` lines:**
  `hevm was only able to partially explore the test <test> due to:` and what follows,
  and `<test> all branches reverted`. Under the first, the solver's own message runs
  on at column 0 for a line or two (`solver-missing.txt`).
- **When nothing matches the prefix, hevm exits 0 and writes nothing at all**
  (`nothing.txt`, from `--prefix test_NothingMatches`). The default prefix, `prove`,
  does the same on these corpora.
- **It cannot read what forge writes by default.** `no-ast.txt` is what it says: it
  needs the `ast` key in the artifacts, which `forge build --ast` writes.
- **Exit status:** 1 when any test failed or it could not run, 0 otherwise, including
  when it ran no test.
- `--verb 2` adds a trace tree under the counterexample, with box-drawing lines.
- `--smt-timeout 1`, `--max-iterations 0`, `--early-abort`, `--only-deployed` and
  `--coverage` printed the same verdicts as the plain run on `both.txt`'s corpus.
- **There is no JSON output.** `--json` and `--match-test` are invalid options. The
  options are in `help.txt`.

## What these runs settled about running it

- **A proof that deploys its target with `new` fails as forge 1.9.0 builds it**
  (`deploy-code-not-recognized.txt`). forge's dynamic test linking (`dynamic_test_linking`,
  on by default) rewrites the test's `new Counter()` into
  `Counter(payable(VmContractHelper...(cheat code address)))`, a generated helper that calls
  `vm.deployCode`. hevm 0.58.0 does not know that cheat code: `test_Proof_deployAndSet` is
  `[FAIL]` with `all branches reverted`, and the warning says `Cheat code not recognized:
  0x9a8325a0`, which is `deployCode(string)`. The proof that deploys nothing passes beside it.
  With `FOUNDRY_DYNAMIC_TEST_LINKING=false` in the environment of the build, the compiled line
  is `new Counter()` again and the same proof passes (`deploy-with-linking-off.txt`). Captured
  2026-12-15 on `sources/ProofDeploy.t.sol` beside `HoldsProbe.t.sol`, in a client with
  forge-std and the scaffold's build settings.
- **A proof contract has to inherit forge-std's `Test`.** Two contracts with
  `test_Proof` functions and no base contract, under `test/proofs/`, gave hevm nothing
  to do: exit 0, no output.
- **With solc 0.8.38 seeded where forge looks for it** (`/root/.svm/0.8.38/`),
  `forge build` used that binary and downloaded nothing. The image's Dockerfile puts
  it there now. forge prints nothing when it installs a compiler of its own, so a build
  log is no evidence of which it used: the Dockerfile's check runs with no network.

## Files

| File | What was run | Exit |
|---|---|---|
| `both.txt` | `sources/ProofProbe.t.sol`: one proof that holds, one a counterexample breaks | 1 |
| `fails.txt` | the same, `--prefix test_Proof_staysBelow100` | 1 |
| `holds.txt` | the same, `--prefix test_Proof_setThenRead` | 0 |
| `depth-limited.txt` | the same as `both.txt`, `--max-depth 2` | 1 |
| `solver-missing.txt` | the same as `both.txt`, `--solver cvc5` | 1 |
| `verb-2.txt` | the same as `both.txt`, `--verb 2` | 1 |
| `holds-only.txt` | `sources/HoldsProbe.t.sol`: one proof that holds | 0 |
| `two-contracts.txt` | `sources/HoldsProbe.t.sol` and `sources/BreaksProbe.t.sol` | 1 |
| `nothing.txt` | `sources/ProofProbe.t.sol`, `--prefix test_NothingMatches` | 0 |
| `deploy-code-not-recognized.txt` | `sources/ProofDeploy.t.sol` and `HoldsProbe.t.sol`, as forge builds them | 1 |
| `deploy-with-linking-off.txt` | the same, the build with `FOUNDRY_DYNAMIC_TEST_LINKING=false` | 0 |
| `no-ast.txt` | `sources/ProofProbe.t.sol`, after `forge build` without `--ast` | 1 |
| `no-out.err` | the same with no `out/` at all: stderr, the only output | 1 |
| `help.txt` | `hevm test --help` | 0 |
| `version.txt` | the four tools' versions | |

Each `.txt` is stdout, byte for byte, except that the trailing `hevm exit N` line of
the capture was removed from `holds-only.txt` and `two-contracts.txt`. In `no-ast.txt`
and `no-out.err` the project's mount path is shown as `<project>`.

`build-info-proofs-holds.json` and `build-info-proofs-two.json`, under
`tests/fixtures/forge-1.9.0/`, are forge's build-info of the same two corpora without
forge-std, where the proof contracts have no base contract. They are small for that
reason. The same two files with `Test` give a build-info of 16.5 MB, because forge
1.9.0 writes the full AST of every source into it.
