# Engagement Intake: fill with the client and auditor before running stages

Engagement: _
Date: _
Client: _
Protocol whitepaper / docs: _

## Target
- Repo: _
- Commit under audit: _
- Baseline commit (for upgrades; else `null`): _

## Architecture (drives stage applicability)
- Proxy architecture(s): UUPS / Transparent / Beacon / Diamond-ERC2535 / none
- Core contracts (mutation triage + selector focus): _
- External integrations (oracles, DEXs, lenders): _

## Standards (Stage 6)
- Applicable ERCs: ERC20 / ERC721 / ERC1155 / ERC4626 / NONE

## Testing scope (Stage 7)
- Mainnet-fork tests required? yes / no
- Fork RPC endpoint available? (name only, value goes in .env): HACVSP_FORK_RPC
- Differential reference implementations to mirror: _

## Fuzzing (Stage 10)
- Engines: forge / echidna / medusa (default all three)
- Echidna target contract (if echidna enabled): _
- Invariant runs/depth for smoke vs release: 256/50 vs 100000/500

## Formal layers (Stages 11-12)
- Kontrol proof corpus match (default `test_Proof*`): _
- Non-vacuity rationale documented in `review/KONTROL_VACUITY.md`: yes / no

## Sign-off (Stages 13-14)
- Auditor (registry entry in `review/REVIEWERS.json`): _
- Signing wallet (`ledger`, `trezor`, `browser`, or `account` with `--account <name>`): _

## Secrets checklist (0600 .env: variable names only here)
- [ ] HACVSP_FORK_RPC (if fork tests)
