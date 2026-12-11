// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title A synthetic target for solc's SMTChecker: one property that holds
///         and one assertion that a counterexample breaks.
contract SmtProbe {
    uint256 private total;

    function holds(uint256 a) public pure returns (uint256) {
        require(a < 100, "too large");
        return a + 1;
    }

    function breaks(uint256 a) public pure {
        assert(a < 5);
    }

    function adds(uint256 a) public {
        total = total + a;
    }
}
