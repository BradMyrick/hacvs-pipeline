pragma solidity >=0.8.28 <0.9.0;

interface Vm {
    function prank(address) external;
}

import {Counter} from "../src/Counter.sol";

contract CounterTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    Counter internal counter;
    address internal constant USER = address(0xBEEF);

    function setUp() public {
        counter = new Counter();
    }

    function test_increment() public {
        counter.increment();
    }

    function test_setNumberAsOwner() public {
        vm.prank(address(this));
        counter.setNumber(4);
    }

    function test_open() public {
        counter.open(USER);
    }
}

contract CounterViewTest {
    function test_viewy() public {
        Counter c = new Counter();
        c.viewy();
    }
}
