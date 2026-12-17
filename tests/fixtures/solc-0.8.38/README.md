# Real solc output, captured once

`solc 0.8.38` (`0.8.38+commit.1835d247.Linux.g++`), the first of the compilers
`docker/pins.env` lists, with z3 5.5.0 on its path, run through `--standard-json` on the
synthetic sources under `sources/`. Both are the tools image's own binaries, and their sha256 are
the ones `SOLC_0_8_38_SHA256` and `Z3_SHA256` give in `docker/pins.env`. No stage was run to
get these files.

## What the SMTChecker reports, and what it does not

- **It always exits 0.** With violations, with none, and when it could not run.
- **A violation** is an entry of type Warning whose message starts `CHC: ` or `BMC: `
  and ends ` here.`, and goes on with `Counterexample:` and the transaction trace on
  the lines below. `sourceLocation` gives the file and the byte offsets.
  `formattedMessage` gives the line, after `--> `.
- **The error code does not say what an entry is.** Every CHC violation is 6328. BMC
  gives each kind its own: 4661 for an assertion, 2661 for an overflow.
- **`N verification condition(s) proved safe!`** is of type Info (1391 for CHC, 6002 for
  BMC) and has no location. solc prints it for a count above zero only.
- **With no solver it still compiles and exits 0.** The contract is in `contracts` and
  there are two entries: `Solver z3 was selected for SMTChecker but it is not
  available.` (8158, or 4458 for a solver that is not in the system) and
  `CHC analysis was not possible since no Horn solver was found and enabled.` (7649).
  BMC says `BMC analysis was not possible since no SMT solver was found and enabled.`
  (7710).
- **Pointed at a contract that is not in the source**, through
  `settings.modelChecker.contracts`, it checks nothing and warns: 7400,
  `Requested contract "NoSuchContract" does not exist in source ...`.
- **A file that does not compile** gives one entry of severity `error` (9182 here) and
  no `contracts`.
- **With the targets SPEC names, ordinary checked arithmetic is a violation.**
  `number = number + 1` in `counter-all.json` is
  `CHC: Overflow (resulting value larger than 2**256 - 1) happens here.`, with a
  counterexample. Every checked addition gets one.
- Two entries without a location say how the checker was set up: 3993, the BMC engine
  is deprecated, and 5724, `N unsupported language feature(s)`.
- The compiler's own warnings about the code ('send' is deprecated, and so on) are
  entries of type Warning with a location, like a violation, and are told apart by
  their message.

## What these runs settled about running it

- **A run killed by its clock or by its memory bound writes nothing** and exits 124
  (timeout) or 137 (SIGKILL). No file here can show that. The exit code of the
  invocation can.
- **The checker does not finish on forge-std.** Compiled on its own with
  `engine: "all"`, `StdCheats.sol`, `StdConfig.sol`, `StdStorage.sol`, `StdChains.sol`,
  `Test.sol`, `Base.sol`, `Config.sol` and `Script.sol` were killed at 60 s with no
  output. Every other file of forge-std took 0 to 12 s. A test file inherits this
  through `import "forge-std/Test.sol"`: `test/proofs/ProofProbe.t.sol` was killed at
  100 s.
- **Limiting the checker to the file's own contract does not change that.** The same
  test file with `contracts` set to its own contract was killed at 60 s.
- **Remappings go in the input.** solc 0.8.38 refuses them on its command line in
  standard JSON mode (`Error: Import remappings are not accepted on the command line
  in Standard JSON mode.`); `settings.remappings` in the input takes them.
- solc needs z3 on its path. The binary does not carry a solver.

## Files

| File | What was run |
|---|---|
| `smtprobe-all.in.json`, `smtprobe-all.json` | `sources/SmtProbe.sol`, engine `all`: one assertion a counterexample breaks, one addition that can overflow, one addition that cannot |
| `smtprobe-chc.in.json`, `smtprobe-chc.json` | the same source, engine `chc` |
| `smtprobe-bmc.in.json`, `smtprobe-bmc.json` | the same source, engine `bmc` |
| `smtprobe-nosolver.json` | the `chc` input, run with a path that cannot reach z3 |
| `smtprobe-bmc-nosolver.json`, `smtprobe-all-nosolver.json` | the `bmc` and the `all` engine, run the same way |
| `smtprobe-eld.json` | the `chc` input with `solvers: ["eld"]`, which the image does not have |
| `smtprobe-no-such-contract.in.json`, `smtprobe-no-such-contract.json` | the `chc` input with `contracts` naming a contract that is not there |
| `counter-all.in.json`, `counter-all.json` | the scaffold's `Counter`, engine `all` |
| `cleanprobe-all.in.json`, `cleanprobe-all.json` | `sources/CleanProbe.sol`: one assertion the checker confirms, nothing it warns about |
| `mythprobe-none.in.json`, `mythprobe-none.json` | `sources/MythProbe.sol`, engine `none`: the compiler's own warnings only |
| `stdmath-all.in.json`, `stdmath-all.json` | forge-std's `StdMath.sol`, engine `all`: nothing to check |
| `broken.in.json`, `broken.json` | `sources/Broken.sol`: a parse error |
| `solc-help.txt` | the model checker options in `solc --help` |
| `version.txt` | `solc --version` and `z3 --version` |

Every `.in.json` sets the remapping forge-std needs, the optimizer at 200 runs,
`viaIR`, `evmVersion` osaka, the five targets SPEC name and a solver timeout of
120000 ms. The engine is `all` except where the table says otherwise. Each `.json`
without `.in` is solc's stdout, byte for byte, except that the trailing `solc exit 0`
line of the capture was removed from `cleanprobe-all.json`.

Recaptured on 2026-12-15 as the control for `tests/fixtures/solc-0.8.39` and
`tests/fixtures/solc-0.9.0`, in the tools image the pin names. Twelve files came out byte for
byte alike. Three had been written pretty-printed, the same JSON (`cleanprobe-chc-assert.json`,
`mythprobe-chc-assert.json`, `smtprobe-chc-assert.json`), and `broken.json` had been the
output of an earlier draft of `broken.in.json`, its parse error at byte 51 where that input
has it at 90. All four are now as solc wrote them for the inputs beside them. The outputs of
0.8.39 and 0.9.0, made by the same procedure, are in those two directories.

The no-solver runs called solc by its absolute path with `PATH=/usr/bin:/bin`. A
path that still holds `/usr/local/bin` reaches z3, which is where the image links it.
