# Stage 12 Runbook: EVM-Level Theorem Proving with Kontrol

**Cadence:** RELEASE tier · **Gate:** GO/NO-GO · **Long-running: `hacvsp stage 12 --engagement <slug> --detach`**
**Spec criteria:** _Zero failed Kontrol proofs; every proof recorded PASSED by `kontrol list`; the vacuity document names every proof that passed._

On a project with forge-std and one proof contract, `kontrol build` took 108 to 166 s and one
proof 16 to 40 s. One proof under a depth limit of 1 ran for 20 minutes before it was stopped,
and its record stayed PENDING with one node pending.

## What Kontrol does
It runs each matched Foundry test function for every symbolic input, at the bytecode level,
through the K Framework's KEVM semantics. A revert inside the test function is a failure. The
first `kontrol build` compiles the semantics into `out/kompiled`.

## Controls (engagement.json, applicability)
- `kontrol_match` is the regular expression `kontrol prove --match-test` is given, `Proof*` by
  default. It is matched against the whole signature, contract name included, so `Proof*`
  selects every function of a contract whose name holds "Proo". A function it selects whose
  name starts with none of `test`, `prove` and `check` is let through where it reverts, and the
  gate names that in a warning. Write `test_Proof_` to select the proof corpus and nothing else.
- The runner on this branch splits `kontrol_match` on `|` and runs `kontrol prove` once for each
  part, and reads `kontrol_coverage_min_pct` into a summary. No gate measures a coverage
  percentage: Kontrol 1.0.255 has no command that gives one.

## Gate evaluation
The gate is `hacvsp.gates.stage_12`. It reads run-scoped artifacts sealed with the run, the
runner on this branch seals none of them yet, and their names are in the evaluator's docstring.
Until then the stage is NO_GO.

- The corpus is every function in the sealed build-info whose name starts with `test_Proof`, the
  corpus Stage 11 checks with hevm.
- `kontrol list` is the account that is trusted. Each proof of the corpus lands in one of four
  buckets: `passed`, `failed`, `errored` and `timed_out`. GO needs every one passed. A record is
  PASSED only with no node pending, failing, stuck, refuted or bounded, at least one terminal
  node, `admitted: False`, no subproof, and `PROOF PASSED` printed for it by `kontrol prove`.
  A proof that ran out of its iterations is printed `PROOF FAILED` and recorded `PENDING`.
- `kontrol list` lists every proof on disk, from any run, and `kontrol prove` reports a proof
  that is already there without running it. A record for a function this run did not select
  fails the run, the `setUp` of a contract whose tests were selected aside. A `setUp` record
  has to be PASSED. The build and the proofs start from an empty `out/`.
- A function the run selected that is not in the corpus needs a record like any other. One that
  is FAILED fails the run.
- Each `kontrol prove` call must have exited 0, or 1 with a FAILED or PENDING record among the
  selected functions. Any other exit, a traceback on its stderr, a tolerated call and a killed
  call are errored or timed out. `kontrol build` must have exited 0 and printed its success
  line.
- The compiler every sealed build-info records is put in the verdict, and one the pin does
  not carry fails the gate (`build.compiler`; plan D58, since Stage 2 records the compiler of
  the build). The Kontrol image carries every compiler `docker/pins.env` lists where its
  forge (1.5.1) looks, `/home/user/.svm/<version>/` (`docker/kontrol.Dockerfile`), so the
  stage runs with no network. The gate reads the version the build-info records, not the
  hash of the binary. A build naming a compiler the image does not carry fails there, since
  forge would have to fetch it. Until 2026-12-15 the image held none: forge fetched one at
  run time (on 2026-12-11 it picked 0.8.33 by itself where `foundry.toml` named none), and
  the stage kept a network for it.
- Non-vacuity: `review/KONTROL_VACUITY.md` has to exist and to name every proof that passed.
  Its sha256 goes into the verdict's details. No signature binds that digest: Stage 13 signs
  its three review documents, the access matrix, the ratifications, the acknowledgements and
  the toolchain, and the published bundle holds neither the record nor the ledger. A proof
  whose record counts vacuous nodes (nodes no state reaches) is named in a warning. Whether
  the document's argument holds is the auditor's statement.
- Verifying the stage end to end on a synthetic engagement needs that record, and nobody
  should have to write a review for it. `python3 tests/e2e_vacuity.py <slug>` writes a
  synthetic record naming exactly the proofs the latest Stage 12 verdict passed, and
  `hacvsp gate 12 --engagement <slug>` re-evaluates that run without running the stage. The
  tool refuses where the engagement has no Stage 12 verdict, where that verdict passed no
  proof, and where a record is already there. The synthetic record says what it is, and
  Stage 13's gate refuses it: it takes a synthetic engagement through this stage and no
  further.
- `forge build --force` clears `out/`, and with it the semantics in `out/kompiled`. Take
  build-info into another output directory, or before `kontrol build`.
