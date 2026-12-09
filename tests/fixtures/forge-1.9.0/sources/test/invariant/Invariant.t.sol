pragma solidity >=0.8.28 <0.9.0;

import {Test} from "forge-std/Test.sol";

import {Counter} from "../../src/Counter.sol";

contract Handler is Test {
    Counter public counter;
    uint256 public calls;

    constructor(Counter c) {
        counter = c;
    }

    function doIncrement(uint256) external {
        counter.increment();
        calls++;
    }
}

contract InvariantTest is Test {
    Handler internal handler;

    function setUp() public {
        handler = new Handler(new Counter());
        targetContract(address(handler));
    }

    function invariant_callsMatchNumber() public view {
        assertEq(handler.calls(), handler.counter().number());
    }
}

contract InvariantHolds is Test {
    function invariant_true() public pure {
        assertTrue(true);
    }
}
