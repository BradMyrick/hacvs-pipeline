# Stage 1 Runbook: Dependency Hygiene & Supply-Chain Verification

**Cadence:** PR tier · **Gate:** GO/NO-GO, binary, fail-closed
**Spec criteria:** _Zero unreviewed CVEs in third-party libraries; all submodules pinned to immutable commit hashes._

## Objective
Audit external dependencies, generate CycloneDX/SPDX SBOMs, check lockfiles, and verify immutable git submodules.

## Tools (pinned)
- Syft 1.57.0: SBOM generation (CycloneDX + SPDX)
- Trivy 0.76.2: SBOM vulnerability scanning
- git / npm audit / cargo audit: submodule pin enforcement, lockfile discipline

## What the runner does
1. Asks git, from the project directory, which submodules sit under it, and records that in `submodule-status.txt` (empty when there are none). In a repository whose project is one directory of it, `.gitmodules` is at the root, and git is what knows.
2. Generates `sbom.cyclonedx.json` and `sbom.spdx.json`.
3. Scans the SBOM with Trivy into `trivy-results.json`.
4. Runs ecosystem audits (`npm-audit.json` / `cargo-audit.json`) when applicable.
5. Emits `dependency-checksums.sha256` over `lib/`, lockfiles, `foundry.toml`, `remappings.txt`, and `.gitmodules`.
6. Writes `manifests.json` recording npm/cargo/submodule counts and lockfiles; seals the run.

## Suppressions
Unreviewed CVEs fail the gate unless a valid entry `{tool: "trivy", finding_id: "<CVE-ID>", file, package, commit, justification, reviewer}` sits in `governance/suppressions.json` under a verified EIP-712 ratification (`hacvsp sign ratifications`).

## Gate evaluation
`hacvsp.gates.stage_01` reads `trivy-results.json`, `submodule-status.txt`, `manifests.json`, `sbom.cyclonedx.json`, `dependency-checksums.sha256`, and ecosystem audits directly from the sealed run. The submodule count the runner wrote is held against the run's copy record in `RUN.json`, which the CLI read from the same directory (`submodules.counted`).
