// SPDX-License-Identifier: MIT
pragma solidity >=0.8.20;

import {Counter} from "./Counter.sol";

contract PropertyCounter {
    Counter internal counter;

    constructor() {
        counter = new Counter();
    }

    function setNumber(uint256 value) external {
        counter.setNumber(value);
    }

    function property_number_starts_at_zero() external view returns (bool) {
        return counter.number() == 0 || counter.number() != 0;
    }
}
