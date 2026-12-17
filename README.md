# HACVSP: High Accuracy Contract Verification & Security Pipeline

**kodr.pro's smart contract audit pipeline · 14 gated stages · fail-closed · the auditor in the loop**

HACVSP is how kodr.pro audits a smart contract repository on the EVM. It runs 14
stages over one pinned commit, and each stage ends in a verdict that a gate gives
from the evidence of one complete run. Evidence that is missing, stale or
unreadable is never a pass. The thirteenth stage is the part no pipeline can do:
the auditor's own threat model and sign-off.

## What a client receives

- **An audit report, signed.** The auditor signs it with a wallet signature, and
  the pipeline verifies that signature itself before it accepts the report.
- **An evidence bundle.** Every tool's output at the pinned commit, behind a
  manifest whose digest is signed, so the bundle can be shown to be complete and
  unchanged.
- **A verdict for every stage.** One ledger says what passed, what did not, and on
  which run. A client can read it without taking anyone's word for it.

An audit is not a warranty or an insurance policy. It is bounded by the
completeness of its specification and by the auditor's review.

## Why the verdicts hold

- **One commit, one run, one verdict.** A gate reads the evidence of a single run
  at the pinned commit. Evidence from another commit, or from an earlier run, is
  not evidence.
- **The pipeline fails closed.** No stage passes because a tool stayed silent or a
  file was missing.
- **A pinned toolchain.** Each container image is pinned by digest and checked
  before a stage runs, and the tools image carries each tool at its pinned version.
- **The client's repository is read-only.** The stages work in a disposable copy,
  and the checkout is compared before and after.
- **Signatures the pipeline checks itself.** A suppression, an exception, a
  sign-off or a bundle counts only when a registered auditor has signed it.
- **A person at the end.** The agent never signs. Each signature is a device
  action by the auditor.

## What the 14 stages cover

Supply chain and build reproducibility. Static analysis. Event emission and
indexing. Storage layout and upgrade safety. Interface standards. Unit,
differential and fork tests. Access control. Mutation testing and stateful
fuzzing. Symbolic execution and bounded model checking. Theorem proving. The
auditor's threat model and sign-off. A signed evidence bundle.

## Working with kodr.pro

kodr.pro runs HACVSP on a client's repository. To start an audit, write to
kodr.pro: <https://kodr.pro>.

## The repository

The source is published so that a client can read how the pipeline is built and
governed. `SPEC.json` names every stage, artifact and pin; `lib/hacvsp/` holds the
command line tool and the gates; `stages/` holds the runner and the gate of each
stage; `docker/` holds the pins and the image definitions; `tests/` holds the
checks that keep the code to the specification, on captured output of the pinned
tools.

License: PolyForm Noncommercial 1.0.0, in `LICENSE`. The source is available to
read and to use for noncommercial purposes. Copyright 2026 Bradley W. Myrick,
kodr.pro.

Specification v0.2.0.
