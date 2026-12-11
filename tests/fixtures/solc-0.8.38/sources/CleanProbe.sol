// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

/// @title A synthetic target with one assertion the checker can prove and no
///         arithmetic, division or transfer for it to warn about.
contract CleanProbe {
    uint256 private total;

    function set(uint256 value) external returns (uint256) {
        require(value < 100, "too large");
        total = value;
        assert(total < 100);
        return total;
    }
}
