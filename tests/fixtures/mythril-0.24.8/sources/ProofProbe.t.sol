// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

import "forge-std/Test.sol";

/// @title A synthetic proof corpus for hevm: one property that holds for every
///         input, and one that fails for some.
contract ProofProbe is Test {
    uint256 private total;

    function test_Proof_setThenRead(uint256 value) public {
        total = value;
        assertEq(total, value);
    }

    function test_Proof_staysBelow100(uint256 value) public {
        total = value;
        assertLt(total, 100);
    }
}
