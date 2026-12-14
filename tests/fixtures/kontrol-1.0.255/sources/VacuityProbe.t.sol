// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import "forge-std/Test.sol";

contract Parity {
    function parityOf(uint256 value) external pure returns (uint256) {
        return value % 2;
    }
}

/// @title A synthetic corpus for the counts `kontrol list` gives each proof.
contract VacuityProbe is Test {
    Parity internal parity;

    function setUp() public {
        parity = new Parity();
    }

    /// The inner branch needs the parity to be 1 and 0 at once, so no state reaches it.
    function testProof_deadBranch(uint256 value) public {
        uint256 p = parity.parityOf(value);
        if (p == 1) {
            if (p == 0) {
                assert(false);
            }
        }
        assertTrue(p <= 1);
    }

    /// Holds for every input.
    function testProof_holds(uint256 value) public {
        uint256 p = parity.parityOf(value);
        assertTrue(p <= 1);
    }

    /// Fails for some input.
    function testProof_fails(uint256 value) public {
        uint256 p = parity.parityOf(value);
        assertTrue(p == 1);
    }
}
