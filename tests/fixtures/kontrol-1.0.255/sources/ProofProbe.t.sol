// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import "forge-std/Test.sol";
import "../src/Counter.sol";

/// @title A synthetic proof corpus for one capture: a proof that holds, and
///         one that a counterexample breaks.
contract ProofProbe is Test {
    Counter public counter;

    function setUp() public {
        counter = new Counter();
    }

    function testProof_setThenRead(uint256 value) public {
        counter.setNumber(value);
        assertEq(counter.number(), value);
    }

    function testProof_numberStaysBelow100(uint256 value) public {
        counter.setNumber(value);
        assertLt(counter.number(), 100);
    }
}
