# Stage 8 Runbook: Access Control & Privilege Matrix Validation

**Cadence:** RELEASE tier · **Gate:** GO/NO-GO
**Spec criteria:** _Zero unauthorized callers can execute privileged state-modifying functions; 100% concordance between declared matrix and executable tests._

## Objective
Generate an Access Control Matrix from the build's ASTs, listing every public and external function with the roles allowed to call it, and run the repository's access-control assertion suite.

## What the runner does
1. **Extract** (`tools/access-matrix`) every public/external function from the canonical ASTs with modifiers, require-based auth sniffs, pausable detection, and role classification → `artifacts/ACCESS_CONTROL_MATRIX.{json,md}` (spec schema: contract, function_signature, allowed_roles, is_pausable, timelock_delay_seconds).
2. **Generate** the assertion harness `test/access-control/GeneratedAccessMatrix.t.sol`: for every non-PUBLIC state-changing row, a test that `vm.prank(UNPRIV)` + `vm.expectRevert()`; PUBLIC rows get informational probes. Rows with exotic arg types (arrays/structs) are listed as MANUAL rows. The checkout is read-only: a repository that holds neither the harness nor a `GeneratedAccessMatrix.t.sol.example` gets the skeleton in the run's artifacts, as `artifacts/runs/<run_id>/GeneratedAccessMatrix.t.sol.example`.
3. **Enforce** by running `forge test --match-path 'test/access-control/*'` (declared + generated + manual suites).
4. **Concordance check**: every state-changing matrix row must have an executable test named `test_matrix_<Contract>_<fn>`, in the generated harness or in `ManualAccessMatrix.t.sol`. The gate requires that a test of that name ran and passed.

## Role heuristics (expert-ratified at Stage 13)
`onlyOwner/onlyAdmin → OWNER` · `onlyRole(X)/hasRole(X) → ROLE(X)` · `onlyTimelock → TIMELOCK` · `onlyGuardian → GUARDIAN` · no modifier, comparison or called function that checks `msg.sender` or `tx.origin` on a state-changing function → `PUBLIC` (**must be intentional**). A function that authorizes by `tx.origin` fails the gate.

## Operator wiring
When the repository holds no harness, copy the skeleton from the run's artifacts to `test/access-control/GeneratedAccessMatrix.t.sol` in the repository. Until it is wired, the generated harness names its target `UNWIRED_TARGET_CONTRACT`, so the build stops at it. Set the import and the `setUp()` deployment, implement MANUAL rows in `ManualAccessMatrix.t.sol`, commit, and re-run the stage. Note in review: `timelock_delay_seconds` requires config introspection (expert fills from protocol config review at Stage 13).

## Known limitations (documented, mitigated)
Zero-arg probes reach modifier-based auth checks before body logic; require-based auth after input validation may need MANUAL rows with realistic args. The concordance check forces coverage either way.
