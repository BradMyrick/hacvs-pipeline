// SPDX-License-Identifier: MIT
pragma solidity >=0.8.28 <0.9.0;

/// @title A contract with nothing to flag.
/// @author nobody
contract CleanProbe {
    uint256 public total;

    /// @notice Adds to the total.
    /// @param amount How much to add.
    function addToTotal(uint256 amount) external {
        total += amount;
    }
}
