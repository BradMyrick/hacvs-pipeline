// SPDX-License-Identifier: MIT
pragma solidity >=0.8.20;

import {Counter} from "./Counter.sol";
import {Test} from "forge-std/Test.sol";

contract ProofTest is Test {
    function test_Proof_setThenRead(uint256 value) public {
        Counter counter = new Counter();
        counter.setNumber(value);
        assert(counter.number() == value);
    }
}
