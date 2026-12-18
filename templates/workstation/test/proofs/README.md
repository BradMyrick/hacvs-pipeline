# test/proofs: the formal property corpus (Stages 11 and 12)

Functions named `test_Proof*` under `test/proofs/` are the proof corpus that
both stages read.

- **Stage 11** runs three engines: solc's SMTChecker on each `assert`, hevm on
  this corpus (`hevm test --prefix test_Proof`), and Mythril. A proof that fails
  under hevm blocks the stage, a warning from hevm does too, and so does an
  empty corpus.
- **Stage 12** runs Kontrol over every function in the build whose name starts
  with `test_Proof`, at the bytecode level. GO needs each one recorded PASSED by
  `kontrol list`. No gate measures a coverage percentage: Kontrol 1.0.255 has no
  command that gives one.

```solidity
contract Proofs is Test {
    /// The conservation property, for the inputs the proof engine chooses.
    function test_Proof_conserves(uint256 amount, address who) public {
        amount = bound(amount, 0, 1e30);
        // the property: the balance changes by exactly `amount`
    }
}
```

Guidelines:
- one property per `test_Proof*` function, named after the invariant it checks;
- write `kontrol_match` as `test_Proof_` to select this corpus and nothing else.
  A function the pattern selects whose name starts with none of `test`, `prove`
  and `check` is let through where it reverts, and Stage 12's gate names it;
- avoid `vm.prank`-dependent control flow when the property is universal;
- write `review/KONTROL_VACUITY.md`: which variables are symbolic, why inputs
  stay unconstrained, and the name of every proof that passed. Stage 12's gate
  requires that it names each one.
