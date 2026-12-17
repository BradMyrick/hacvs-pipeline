// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

import "forge-std/Test.sol";
import "src/Counter.sol";

/// @title A proof that deploys its own target with `new`. forge 1.9.0's dynamic
///         test linking rewrites that `new` into a call to vm.deployCode, which
///         hevm 0.58.0 does not know.
contract ProofDeploy is Test {
    function test_Proof_deployAndSet(uint256 value) public {
        Counter counter = new Counter();
        counter.setNumber(value);
        assertEq(counter.number(), value);
    }
}
