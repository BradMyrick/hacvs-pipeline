# HACVSP Contract Workstation

A pipeline-compliant Foundry scaffold for developing EVM contracts under
**HACVSP v0.2.0** (kodr.pro's smart contract audit pipeline).

## Layout -> Stage mapping

| Path | Pipeline stage |
|---|---|
| `foundry.toml` (via_ir, runs 200, ipfs, SMTChecker) | 2, 11 |
| `test/compliance/` | 6 (ERC-20/721/1155/4626 canonical suites) |
| `test/unit/` | 7 |
| `test/differential/` | 7 (math vs reference implementations) |
| `test/fork/` | 7 (mainnet-fork: oracles, flash loans, liquidity) |
| `test/access-control/` | 8 (declared + `GeneratedAccessMatrix.t.sol` + manual) |
| `test/invariant/` (Handler + Actors + ReentrancyReceiver) | 10 |
| `fuzz/echidna.yaml`, `fuzz/medusa.json` | 10 |
| `test/proofs/` | 11 (hevm symbolic checking) + 12 (Kontrol EVM checking) |

In `fuzz/medusa.json`, list the contracts medusa may fuzz in `targetContracts`. The Stage 10
gate requires a non-empty list. Property functions are named `property_...` for both engines.

## Quick start

```bash
hacvsp init MyProtocol --dir ~/dev/MyProtocol   # or: /hacvsp-init MyProtocol
cd ~/dev/MyProtocol
forge install foundry-rs/forge-std --no-commit  # pin submodules (stage 1)
forge build && forge test
```

## Gate expectations (fail-closed)

1. Submodules and dependencies pinned to immutable commits; lockfiles committed.
2. Compiler settings locked (`via_ir`, 200 runs, `ipfs` metadata). Stage 2 records what was
   compiled from build-info.
3. Every critical state mutation emits an indexed event (Stage 4).
4. Any finding suppression lives in the engagement's `governance/suppressions.json` and
   requires an EIP-712 wallet ratification (`hacvsp sign ratifications`).
5. Invariant handlers keep the ghost-actor and reentrancy-set architecture.
6. Coverage or mutation exceptions live in the engagement's `governance/EXCEPTIONS.json`
   under the same wallet ratification.

## Proof corpus naming

- hevm (Stage 11) and Kontrol (Stage 12) check Foundry tests named `test_Proof*` under
  `test/proofs/`, with symbolic inputs and non-vacuity rationale recorded in the engagement's
  `review/KONTROL_VACUITY.md`.
