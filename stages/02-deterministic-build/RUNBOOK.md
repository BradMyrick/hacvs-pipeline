# Stage 2 Runbook: Deterministic Build and Bytecode Size Validation

**Cadence:** PR tier · **Gate:** GO/NO-GO
**Spec criteria:** _Two builds of the run's copy match byte for byte; no contract under the source directories is over the EIP-170 runtime limit or the EIP-3860 initcode limit; every sealed build-info file records the same compiler settings and names a compiler docker/pins.env names._

## Objective
Produce byte-for-byte reproducible build artifacts and validate EVM runtime bytecode and initcode boundaries.

## The compiler
The build is made by the compiler the repository names, in `solc_version` of `foundry.toml`
or through the pragmas. The gate refuses one the tools image does not carry
(`build.compiler`): `SOLC_VERSIONS` in `docker/pins.env` lists that compiler, and the
verdict keeps the one the sealed build-info records.

forge builds with whatever the repository names and fetches a compiler the image lacks
over the network. Captured 2026-12-14: with `solc_version = "0.8.37"` it fetched that
release and printed nothing; with no `solc_version` and a pragma only 0.8.29 satisfies, it
printed `installing solc version "0.8.29"`. Both sealed a build-info naming the other
compiler. With the network taken away the build fails instead. A repository passes this
check by naming a carried compiler, or by pragmas that one satisfies.

## Compiler settings
`via_ir`, optimizer runs, `bytecode_hash` and `evm_version` are read from the sealed
build-info, which is the compiler's own record of what it was given. The gate checks that
every sealed file records them and that they agree, and keeps them in the verdict. The
repository's settings are its own: the owner ruled on 2026-12-09 to record what was
compiled.

## What the runner does
1. Builds the run's copy of the pinned commit twice, into two directories of the
   container's own temporary space.
2. `diff -r` of the two → `artifacts/reproducibility.diff`.
3. `measure_build.py` records, with each contract's source path: sizes →
   `artifacts/bytecode-sizes.json`; what each build produced → `artifacts/builds.json`; the
   canonical AST with relativized paths → `artifacts/canonical-ast.json`, which Stages 4
   and 8 read; the settings → `artifacts/compiler-settings.json`; and seals
   `out/build-info/*.json`.
4. Emits `artifacts/reproducible-manifest.sha256` over the files of the first build.

## Gate evaluation
`gate.py` requires: two builds with the same files and contracts, an empty reproducibility
diff, no contract under the source directories over EIP-170 (24576 bytes of runtime code)
or EIP-3860 (49152 bytes of initcode), a non-empty canonical AST, the manifest, compiler
settings that every sealed build-info records and agrees on, and a carried compiler in
every sealed build-info.

## Operator notes
- When `build.compiler` fails it names the compiler: the repository asks for one the
  tools image does not carry. Name a carried one in `solc_version`.
- Non-reproducible builds are usually un-pinned metadata (timestamps, paths) or non-deterministic `block.timestamp`-style constants; both are findings, not noise.
