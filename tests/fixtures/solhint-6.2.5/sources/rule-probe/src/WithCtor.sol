// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

contract WithCtor {
    uint256 public value;

    constructor(uint256 initial) {
        value = initial;
    }

    function set(uint256 next) external {
        value = next;
    }
}
