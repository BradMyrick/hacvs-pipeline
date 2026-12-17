# Real sealed-run artifacts

Files as the runners sealed them on 2026-12-15 for the engagement `e2e-work`, a synthetic
client (a Counter, a Probe and its test handlers). `lib/hacvsp/findings.py` reads them
through the seal, and `tests/test_findings.py` stands the register on them. Kept whole.

| File | The run | What it holds |
|---|---|---|
| `static-analysis-summary.json` | Stage 3, `20261215T145513Z-s03-272079` | 18 unsuppressed findings: 16 Slither, 2 Solhint, with engine, check, severity, file, lines, function and description. None suppressed. |
| `mutation-report.json` | Stage 9, `20261215T155638Z-s09-b0a853` | 33 mutants: 13 killed, 20 survived. Each survivor has a stable id, op, file, loc, from and to. |
| `mythril/src/Probe.sol.json` | Stage 11, `20261215T170107Z-s11-07beb0` | Mythril's 9 issues for one source: SWC id, severity, contract, function, file, line. |
| `mythril/src/Counter.sol.json` | the same run | A clean analysis: `success` true and no issue. |
| `smt/src/Probe.sol.out.json` | the same run | solc's standard-JSON output for the SMTChecker: no violation, one compiler warning. |

Two more captures the tests read are older fixtures: `tests/fixtures/solc-0.8.38/counter-all.json`
(the SMTChecker's one CHC overflow violation) and `tests/fixtures/hevm-0.58.0/both.txt`
(hevm failing `test_Proof_staysBelow100`).

No real run on this host holds a Stage 7 coverage summary: the stage seals the lcov and
its gate recomputes from it, so the register lists no coverage finding.
