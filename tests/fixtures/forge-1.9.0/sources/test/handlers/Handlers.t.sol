// SPDX-License-Identifier: MIT
pragma solidity >=0.8.28 <0.9.0;

import {Test} from "forge-std/Test.sol";

import {Counter} from "../../src/Counter.sol";

contract HandlerA {
    Counter public counter;
    constructor(Counter c) { counter = c; }
    function doIncrement(uint256) external { counter.increment(); }
    function doSetNumber(uint256 x) external { counter.setNumber(x); }
}

contract HandlerB {
    Counter public counter;
    constructor(Counter c) { counter = c; }
    function doSomething(uint256) external { counter.increment(); }
}

contract TwoHandlers is Test {
    HandlerA internal a;
    HandlerB internal b;

    function setUp() public {
        Counter c = new Counter();
        a = new HandlerA(c);
        b = new HandlerB(c);
        targetContract(address(a));
        targetContract(address(b));
    }

    function invariant_numberSmall() public view {
        assertTrue(a.counter().number() < 1000000000000000000000000000000000);
    }
}

contract UnwiredHandler is Test {
    HandlerA internal a;
    HandlerB internal b;

    function setUp() public {
        Counter c = new Counter();
        a = new HandlerA(c);
        b = new HandlerB(c);
        targetContract(address(a));
    }

    function invariant_numberSmall() public view {
        assertTrue(a.counter().number() < 1000000000000000000000000000000000);
    }
}
