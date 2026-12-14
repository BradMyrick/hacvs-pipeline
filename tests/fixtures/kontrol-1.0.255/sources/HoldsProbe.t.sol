// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

import "forge-std/Test.sol";

/// @title A synthetic proof corpus with one proof that holds for every input.
contract HoldsProbe is Test {
    uint256 private total;

    function test_Proof_setThenRead(uint256 value) public {
        total = value;
        assertEq(total, value);
    }
}
