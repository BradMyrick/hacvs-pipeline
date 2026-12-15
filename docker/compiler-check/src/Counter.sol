// SPDX-License-Identifier: MIT
pragma solidity >=0.8.20;

contract Counter {
    uint256 public number;
    event NumberSet(uint256 indexed oldValue, uint256 indexed newValue);

    function setNumber(uint256 newValue) external {
        uint256 oldValue = number;
        number = newValue;
        emit NumberSet(oldValue, newValue);
    }

    function increment() external {
        number = number + 1;
    }
}
