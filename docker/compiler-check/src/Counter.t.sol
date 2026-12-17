// SPDX-License-Identifier: MIT
pragma solidity >=0.8.20;

import {Counter} from "./Counter.sol";
import {Test} from "forge-std/Test.sol";

contract CounterTest is Test {
    function test_increment() external {
        Counter counter = new Counter();
        counter.increment();
        require(counter.number() == 1, "increment did not count");
    }

    function testFuzz_setNumber(uint256 value) external {
        Counter counter = new Counter();
        counter.setNumber(value);
        require(counter.number() == value, "setNumber did not set");
    }
}
