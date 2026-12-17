# The compiler check the image builds run

`make build` ends each image's build by installing every compiler `docker/pins.env` lists
and proving the image's tools at work with each of them, on the tiny project in this
directory. A tool that cannot follow a compiler, or that exits 0 without doing its work,
stops the build. The plan asks for this (D63): a compiler is carried only when every tool
has been shown to work with it.

There are two proofs of one compiler, and `prove-all.sh PINS_ENV [PROVE_SCRIPT]` names
which runs: `prove.sh`, for the tools image (the default), and `prove-kontrol.sh`, for the
Kontrol image. Each refuses an output that would read as success while saying nothing;
`check_outputs.py` says what each report must show.

## The tools image: the four last steps of docker/hacvsp-tools.Dockerfile

| Step | What runs | Network |
|---|---|---|
| 1 | `install_compilers.sh` | each compiler is downloaded |
| 2 | `solcx_lists.py` | none |
| 3 | forge-std, cloned at `FORGE_STD_COMMIT` | the clone |
| 4 | `prove-all.sh` | none |

Each step takes what it reads from a mount. The pin file, this directory, `lib/` and
forge-std are in no layer of the image, and the last step removes what it writes. So a
re-pin, a recorded image digest among them, rebuilds no tool: the build cache of every
step above them is kept.

- `install_compilers.sh PINS_ENV [ROOT]` reads `SOLC_VERSIONS` from the pin file. For each
  compiler it downloads the release's own build, stops unless the binary's sha256 is the
  pin's and unless the binary prints the version and build it is listed by, and installs
  it where forge (`ROOT/root/.svm/<v>/`) and Mythril (`ROOT/root/.solcx/`) look for a
  compiler. The default, `SOLC_VERSION`, also goes to `ROOT/usr/local/bin/solc`. The whole
  table is read before anything is downloaded.
- `solcx_lists.py PINS_ENV` is run by Mythril's own Python. With no network, the build
  stops unless py-solc-x lists exactly the compilers the pin carries: Mythril and forge
  each download a compiler where they find none, with no check against the pin.
- `prove-all.sh PINS_ENV [PROVE_SCRIPT]` runs the named proof for each listed compiler. A
  name that is not a release stops it first.
- `prove.sh VERSION` runs the eleven checks below for one compiler.
- `check_outputs.py WHAT FILE [ARG]` says what a report must show, beyond its tool's exit
  code. The last two of its checks read the report through the pipeline's own readers,
  from the `lib/` that `HACVSP_LIB` names (mounted for the last step alone), so that each
  reader is shown to read what that compiler's tools write. `smt_input.py` prints the
  SMTChecker's input for the counter.
- `tests/fixtures/compiler-check/` holds real output of each tool on this project, and
  `tests/test_compiler_check.py` runs `check_outputs.py` on it and on what it refuses.

The project:

- `src/Counter.sol`: a counter with an event and a checked increment. The SMTChecker
  reports the overflow check of `increment`.
- `src/Probe.sol`: the control. Two faults, each of which a tool is known to report: an
  unchecked addition and an unprotected `selfdestruct`.
- `src/Counter.t.sol`: a test and a fuzz test.
- `src/PropertyCounter.sol`: one property and one method for the fuzzers to call.
- `src/ProofTest.sol`: one proof that holds.

It is built with the scaffold's own settings (`templates/workstation/foundry.toml`) and
the compiler under proof.

forge-std is not in this directory and not in the image. hevm sees a test only through
forge-std's own `Test` (a stand-in at the same path is ignored), so step 3 clones forge-std
at `FORGE_STD_COMMIT` and step 4 puts it under the project's `lib/`. The remapping is in
`remappings.txt`.

## The eleven checks, and what each refuses

| # | Check | Refuses |
|---|---|---|
| 1 | `forge build --build-info --ast --force` | a failed build |
| 2 | the build-info | a build-info that names another compiler, or none: forge downloads a compiler it lacks and prints nothing (captured 2026-12-14) |
| 3 | `forge test` | a failed run, and a run with no test: `Suite result: ok. N passed` with N at least 1 |
| 4 | `forge inspect Counter storage-layout` | a failed inspection, and a layout that lists no `number` of Counter |
| 5 | slither | a report that does not say `success`, and one that does not report `Probe.destroy()` (`src/Probe.sol`) as `suicidal` |
| 6 | Mythril on `src/Probe.sol` with `--solv` | anything but exit 1, a report that fails, and one without an issue in `destroy()` and one in `addUnchecked()`, read by `hacvsp.mythril` |
| 7 | the SMTChecker with that compiler's binary | an output that says no solver was found or was misconfigured, and one that reports no overflow in `src/Counter.sol`, read by `hacvsp.smtchecker` |
| 8 | echidna | a property not held, an error, and a property held after zero calls, read by `hacvsp.echidna` |
| 9 | medusa | `0 test(s) passed`, any failure, and a run with zero calls |
| 10 | hevm on the proof | anything but exactly one `[PASS]` line for the proof. With no AST hevm exits 1; with no test it sees, it exits 0 and prints nothing |
| 11 | the whole | any of the above: `make build` fails |

## The Kontrol image: docker/kontrol.Dockerfile

The Kontrol image's forge (1.5.1) looks for a compiler in `/home/user/.svm/<v>/`. Finding
none there, it fetches the release list and the compiler at run time, which is why Stage 12
kept a network until 2026-12-15.

| Step | What runs | Network |
|---|---|---|
| 1 | `install_compilers.sh` into a staging root, moved to `/home/user/.svm/` | each compiler is downloaded |
| 2 | forge-std, cloned at `FORGE_STD_COMMIT` | the clone |
| 3 | `prove-all.sh PINS_ENV prove-kontrol.sh`, as `user` (uid 1010) | none |

The installer is the one the tools image runs, unchanged. Its copies move to where this
image's forge looks, owned by the account the stage runs as, and the default goes on the
PATH. The proof runs last, as `user`: kontrol works only as the base image's own account.
As in the tools image, each step takes what it reads from a mount, and removes what it
writes. Running as a plain account, its tools also write beside the project: forge its
cache under the home directory, and kore's booster a directory in `/tmp` on each call. The
proof removes those too: its step's layer is empty (read from the export).

`prove-kontrol.sh VERSION [FORGE_STD_SRC]` copies the project with forge-std under `lib/`,
writes `foundry.toml` with the compiler, and runs four checks:

| # | Check | Refuses |
|---|---|---|
| 1 | `forge build --build-info --force` | a failed build |
| 2 | the build-info | a build-info that names another compiler, or none |
| 3 | `kontrol build` | a non-zero exit, and a log without its success line, read by `hacvsp.kontrol.parse_build` |
| 4 | `kontrol prove --match-test "test_Proof*"` | a non-zero exit, a traceback on stderr, and a log without one passing line for `test_Proof_setThenRead`, read by `hacvsp.kontrol.parse_prove` |

Kontrol's profile fetch fails with no network and prints a traceback. Stage 12 turns it
off (`KPROFILE_TELEMETRY_DISABLED`), and so does the proof.

## What showed the need for each refusal

All of it was captured on 2026-12-15, in the tools image, while preparing the compilers
0.8.39 and 0.9.0. The reports are in `tests/fixtures/compiler-check/`.

- **Mythril writes the same 47 bytes** for a clean contract and for an analysis stopped at
  once, and its log is empty at the default level and up to `-v 3`. The first version of
  check 6 accepted a success with no issues, which an analysis that did nothing also
  writes. It now asks for the two planted faults.
- **Every slither detector result carries `elements`**, 520 on this small project. That a
  result has elements says nothing, so check 5 asks for a named finding. Slither also exits
  non-zero when it finds something, so its exit code alone is no evidence.
- **A property contract with no method to fuzz** made echidna and medusa stop at zero
  calls and print that the property passed.
- **hevm printed nothing and exited 0** for a test contract that did not inherit forge-std's
  `Test`, and for a stand-in `Test` placed at forge-std's path.
- **hevm failed a proof that holds** when the test deploys a contract with `new`: forge
  1.9.0's dynamic test linking rewrites the `new` into a call to `vm.deployCode`, a cheat
  code hevm 0.58.0 does not know. The proof builds with `FOUNDRY_DYNAMIC_TEST_LINKING=false`,
  as Stage 11 does.
- **The fuzzers rebuild the project their own way**, without the AST hevm needs, so the
  proof builds again before hevm.
- **Mythril looks for compilers in `/root/.solcx`, forge in `/root/.svm/<v>/`**, and each
  downloads what it does not find, with no check against any hash. A capture that put a new
  compiler in forge's directory only had Mythril give up in seconds.
- **The SMTChecker on a contract with no arithmetic** reported one warning and exited 0 in
  a few milliseconds. Its reader finding nothing looks the same as nothing to check, so
  check 7 asks for the counter's overflow.
- **The release list names a pre-release first.** Its first entry named 0.9.0 on 2026-12-15
  was `0.9.0-pre.1`, so a binary is installed only after it has printed the version and
  build the pin lists it by.

## Not shown here

That a tool's analysis is right. The checks show that each tool compiles, runs, and
reports what it is known to report, with the compiler. What it finds on a real client is
the gate's to judge, stage by stage.
