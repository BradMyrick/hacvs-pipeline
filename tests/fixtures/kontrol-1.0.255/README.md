# Real Kontrol output, captured once

`Kontrol 1.0.255`, the version `docker/pins.env` pins (`BASE_KONTROL_TAG` ends in
1.0.255), in the pinned kontrol image with forge 1.5.1. The projects are synthetic:
forge-std, the scaffold's `Counter`, and the proof contracts under `sources/`. No
stage was run to get these files.

## What Kontrol reports, and what it does not

- **`kontrol list` is the account to trust.** One record per proof on disk: its id,
  `status: ProofStatus.<NAME>`, and eight counts. pyk's `ProofStatus` has three
  members, `PASSED`, `FAILED` and `PENDING`.
- **A proof that ran out of its iterations is printed `PROOF FAILED` and recorded
  `PENDING`** (`prove-pending.log`, `list-pending.txt`).
- **A FAILED record can hold a node pending**, because `fail-fast` stops a proof at
  its first failure (`list-two-runs.txt`: FAILED with one pending and one failing).
- **`vacuous` was 0 in every record captured here.** No run produced a vacuous node.
  A branch that needs a value to be both 1 and 0 gave `PASSED` with 10 nodes and
  `vacuous: 0` (`list-vacuity.txt`). The count is read as written.
- **A proof's id is `<contract>.<function>(<args>):<version>`**, the contract written
  with `%` in place of `/`: `test%proofs%HoldsProbe.test_Proof_setThenRead(uint256):0`.
  `kontrol prove` prints the functions it selected without the version. A contract's
  `init` is run and is listed nowhere.
- **Long names wrap at 80 columns**, onto the next line, with no indent. A marker's
  id can sit on the line under the marker (`prove-fail.log`).
- **The per-function progress lines are truncated with `…` and name nothing.**
- **`kontrol list` lists every proof on disk, from any run** (`list-two-runs.txt`,
  `list-with-stale.txt`). **`kontrol prove` reports a proof that is already there
  without running it** (`prove-again.log`: the same lines, in 4 s).
- **A match that selects nothing is a crash:** exit 1 and
  `ValueError: Test identifiers not found` on stderr (`prove-none.log`,
  `prove-none.err`).
- **A revert inside a test function is a failure.** `require(value < 10, "too large")`
  is a failing node with value 10.
- **A function whose name starts with none of `test`, `prove` and `check` is let
  through where it reverts.** Kontrol warns for each on stderr (`prove-fail.err`: 17).
  The default match `Proof*` selected every function of a contract named `ProofProbe`.
- **A run that stops early can leave the list empty** (`list-after-iter1.txt`: the
  initialization ran out of one iteration), and **a run killed by its clock prints no
  result** (`prove-killed.log`).
- **`--xml-test-report` writes a JUnit file** (`report-holds.xml`): a testcase for
  `init`, for `setUp()` and for each proof, with the time each took and no counts.
- **Exit status of `kontrol prove`:** 0 when every selected proof passed, 1 when one
  failed, is PENDING, or it crashed. `kontrol list` and a successful `kontrol build`
  exit 0.
- `kontrol build` prints `✅ Success! Kontrol project built 💪`. When it fails, the
  line is `An error occurred while building your Kontrol project: ...`, and the reason
  can wrap onto the next line (`build-fail.log`).

## What these runs settled about running it

- **`forge build --force` clears `out/`, and with it `out/kompiled`**, where Kontrol
  keeps the semantics it compiled. The next `kontrol prove` dies with
  `Directory does not exist: .../out/kompiled`. `forge build --out <another directory>`
  leaves it in place.
- **forge 1.5.1 picks a compiler by itself where `foundry.toml` names none**, and
  downloads it: 0.8.33 on 2026-12-11, where the pin is 0.8.38. With the scaffold's
  `foundry.toml` it took 0.8.38, and its build-info says so.
- **forge 1.5.1's build-info is in forge 1.9.0's format** (`ethers-rs-sol-build-info-1`)
  with the AST, and it is 17.5 MB with forge-std. The gate's fixtures use the compact
  build-info of the same corpus without forge-std, under
  `tests/fixtures/forge-1.9.0/`.
- **`kontrol build` took 108 to 166 s** on a project with forge-std, and **one proof
  16 to 40 s.** A proof under `--max-depth 1` ran for 20 minutes before it was
  stopped, and its record stayed PENDING with one node pending.
- **A second `kontrol build` on a project whose `out/kompiled` is not writable fails**
  with `Operation not permitted`, so the build runs in a directory the build owns.
- `kontrol prove` prints a telemetry line first: `Telemetry: sending anonymous usage
  data. You can opt out by setting KPROFILE_TELEMETRY_DISABLED=true`.

## Files

| File | What was run | Exit |
|---|---|---|
| `build.log` | `kontrol build` | 0 |
| `build-fail.log` | `kontrol build` on a source with a reserved word for a function name | 1 |
| `prove-fail.log`, `prove-fail.err`, `list-fail.txt` | `--match-test 'Proof*'` on `sources/ProofProbe.t.sol`: 19 functions selected, 17 of them not tests, one proof FAILED | 1 |
| `prove-pass.log`, `list-pass.txt` | `--match-test "testProof_setThenRead"`, the same source | 0 |
| `prove-again.log` | the same again, with the proof already on disk | 0 |
| `prove-none.log`, `prove-none.err` | `--match-test "testProof_nothingMatches"` | 1 |
| `list-empty.txt` | `kontrol list` after the killed run of `prove-killed.log` | 0 |
| `prove-pending.log`, `list-pending.txt` | `--max-iterations 2` on `sources/VacuityProbe.t.sol`'s loop proof | 1 |
| `prove-killed.log`, `prove-killed.err` | the failing proof under `timeout -s KILL 25`: a header, one function selected, no result | 137 |
| `list-pending-killed.txt` | after the holding proof under `--max-depth 1` was stopped at 1200 s: setUp PASSED, the proof PENDING with one node pending | |
| `prove-solver.err` | `--smt-timeout 1`: the solver refused the definitions | 1 |
| `prove-vacuity.log`, `list-vacuity.txt`, `show-dead.txt` | `--match-test "VacuityProbe.testProof_" --no-fail-fast` on `sources/VacuityProbe.t.sol` | 1 |
| `prove-holds.log`, `prove-holds.err`, `list-holds.txt` | `--match-test 'test_Proof_setThenRead'` on `sources/HoldsProbe.t.sol`, under the scaffold's compiler settings | 0 |
| `prove-two.log`, `prove-two.err`, `list-two.txt` | `--match-test 'test_Proof_'` on `sources/HoldsProbe.t.sol` and `sources/BreaksProbe.t.sol` | 1 |
| `prove-iter1.log`, `prove-iter1.err`, `list-after-iter1.txt` | the holding proof with `--max-iterations 1` | 1 |
| `prove-iter2.log`, `list-iter2.txt` | the holding proof with `--max-iterations 2` | 0 |
| `prove-breaks.log`, `list-breaks.txt` | `--match-test 'test_Proof_staysBelow100'` | 1 |
| `prove-with-stale.log`, `list-with-stale.txt` | the holding proof again, with the failed one still on disk | 0 |
| `prove-killed-proof.log`, `prove-killed-proof.err`, `list-after-killed.txt` | the failing proof under `timeout -s KILL 25` | 137 |
| `list-two-runs.txt` | `kontrol list` after two corpora were checked in one project | 0 |
| `report-holds.xml` | `prove-pass.log`'s run with `--xml-test-report` | 0 |
| `version.txt`, `versions.txt` | `kontrol version`, and beside it forge 1.5.1 | 0 |

Each log is stdout and each `.err` stderr, byte for byte, except that the trailing
`kontrol exit N` line of the capture was removed from the logs. `prove-killed.err`
holds the one word the shell printed.
