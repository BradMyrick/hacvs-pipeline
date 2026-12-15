# HACVSP: High Accuracy Contract Verification & Security Pipeline

**v0.2.0 · EVM · fail-closed · two cadences · the auditor in the loop**

HACVSP runs 14 stages over an EVM repository at one pinned commit and produces
evidence a client can check. A stage is GO only when its gate, reading the
artifacts of one complete run, says so. Stage 13 is the auditor's own threat
model and sign-off. **AiWrangler** (0.1.7) is the agent's check gate: it reads
the plan before code is written and the diff before work is called done, and
it records the owner's acknowledgement when a check asks for human review.

```
SPEC.json ──gates──> hacvsp CLI ──docker(compose)──> stages/01..14
    │                     │                              (run.sh + gate.py)
    └── verify ◄──────────┴── GATE_LEDGER.json ◄──────── binary verdicts
```

## Quick start

```bash
make doctor && make verify && make test   # doctor needs the two images docker/pins.env names
                                          # and `cast` 1.9.0 on the PATH
make ui                                   # operator dashboard :8787
hacvsp audit <repo> --commit <sha> --name <slug>
hacvsp stage 1 --engagement <slug>        # ... through 14
hacvsp sign ratifications --engagement <slug> --wallet ledger   # the auditor, when a
                                          # suppression or an exception is in play
# or conversationally:  /audit <repo>   /hacvsp-init   /hacvsp-signoff
```

## The toolchain

`docker/pins.env` names every tool version, and the hash of each artifact its
publisher gives one for. `make build` builds the two images from it. After a
build, set `TOOLS_IMAGE_DIGEST` and `KONTROL_IMAGE_DIGEST` to the ids that
`docker image inspect <image> --format '{{.Id}}'` prints. An image moved with
`docker save` and `docker load` keeps its id, so a loaded image is used as it
is. The tools image builds on a rootful or a rootless daemon. Solhint's
packages are locked in `docker/solhint/`. The pinned solc is in the tools image
where Mythril and forge look for a compiler (`/root/.solcx` and `/root/.svm`),
and the build stops unless each finds it there. SPEC's `pinned_tool_versions` names the
same versions, and `make verify` fails when the two disagree. The one tool outside the
images is AiWrangler: SPEC names its version, and `make verify` reads the installed
package's manifest and fails when the two differ.

## Signatures

A signature is a wallet signature (EIP-712) that the gate itself verifies through `cast`
1.9.0 against the reviewers in `review/REVIEWERS.json`. The pipeline has no cryptographic
code of its own and signs nothing. The reviewer signs with `hacvsp sign`, on a Ledger, a
Trezor, a browser wallet or a keystore. `doctor` fails where `cast` is missing or is
another version.

- `hacvsp sign ratifications` covers every suppression and every exception in the
  engagement's `governance/` for the pinned commit. One signature covers both files, and
  an entry added or changed afterwards voids it. A suppression that no ratification
  covers suppresses nothing.
- `hacvsp sign signoff` covers the three review documents, both roots, the access matrix
  and the toolchain.
- `hacvsp sign bundle` covers the recomputed bundle manifest digest, toolchain and spec
  version for Stage 14.

## Layout

| Path | Purpose |
|---|---|
| `SPEC.json` | Ground truth (v0.2.0): the spec audits the pipeline (`make verify`) |
| `gates.json` | Derived machine-checkable gate matrix (`make gates`) |
| `bin/hacvsp` + `lib/hacvsp/` | CLI engine (thin host launcher; docker does the work) |
| `docker/` | Pin authority (`pins.env`), Dockerfiles, per-stage compose matrix, Solhint's lock (`solhint/`) |
| `stages/01..14/` | RUNBOOK + runner + gate evaluator per stage |
| `tools/` | sarif-aggregator · event-audit · access-matrix · layout-diff · attest (stdlib Python, unit-tested) |
| `templates/workstation/` | Pipeline-compliant Foundry scaffold (`hacvsp init`) |
| `engagements/` | Per-audit workspaces (ledger, artifacts, work copies, review, bundle) |
| `skills/` + `commands/` + `install/` | OpenCode integration (`/audit`, `/hacvsp-*`) |
| `docs/` | OPERATIONS · INTERACTION_POINTS · SECRETS · DASHBOARD |

## Stage map

**PR tier** 1 supply chain and SBOM · 2 deterministic build + EIP-170/3860 ·
3 static analysis (Slither + Solhint) + suppression governance · 4 event
emission and indexing (AST) · 5 storage and upgrade safety (Diamond,
ERC-7201) · 6 ERC conformance · 7 unit, differential and fork tests + ≥95%
coverage.

**Release gate** 8 access-control matrix · 9 mutation ≥90% kill · 10 stateful
fuzzing (forge, echidna, medusa) · 11 symbolic execution and bounded model
checking (solc SMTChecker with z3, hevm, Mythril) · 12 Kontrol (KEVM) theorem
proving · 13 **the auditor's** threat model and sign-off · 14 evidence bundle,
its manifest digest signed with a cosign or an SSH key.

## Governing invariants

A stage is GO only on the evidence of one complete run at the pinned commit.
Missing, stale or unparseable evidence is NO_GO. So is an unfrozen pin, or an
image whose digest differs from `docker/pins.env`. An audit is bounded by the
completeness of its specification and by the auditor's review: the bundle
records what each tool checked, and at which commit.

Stages 1 to 12 run their tools in a copy of the pinned commit that the CLI
makes under `engagements/<slug>/work/<run_id>/`, and the client's checkout is
mounted read-only. The gate of each of those stages refuses a run that records
no such copy (`run.work`), and every gate compares the checkout before and
after the run, ignored files included (`run.tree_clean_after`). The tests that
hold these checks to the code are `tests/test_workcopy.py`, `WorkCopy` in
`tests/test_integrity.py`, and `DockerRunStage` and `AllRunnersContract` in
`tests/test_runner_lib.py`.

Every run that seals a build names the compiler that made it, and the
compiler must be one `docker/pins.env` names (`build.compiler`). The test
that holds the check to the code is `BuildCompiler` in
`tests/test_integrity.py`.
