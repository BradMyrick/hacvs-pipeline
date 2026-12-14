// SPDX-License-Identifier: MIT
pragma solidity >=0.8.28 <0.9.0;

/// @title A contract in the shape of the scaffold: the pinned compiler range.
contract ScaffoldShape {
    mapping(address => uint256) public balanceOf;

    /// @notice Adds to a balance.
    /// @param who Whose balance.
    /// @param amount How much.
    function credit(address who, uint256 amount) external {
        balanceOf[who] += amount;
    }
}
