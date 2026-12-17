// SPDX-License-Identifier: MIT
pragma solidity >=0.8.38 <0.10.0;

import {Test} from "forge-std/Test.sol";
import {Handler} from "./Handler.sol";
import {ReentrancyReceiver} from "./ReentrancyReceiver.sol";

/// @title InvariantTest: the Stage 10 invariant domains, conservation of capital,
///        solvency and strict access control. The pipeline runs each campaign at the
///        runs and depth its SPEC names, through FOUNDRY_INVARIANT_RUNS and
///        FOUNDRY_INVARIANT_DEPTH.
contract InvariantTest is Test {
    Handler handler;

    function setUp() public {
        // OPERATOR: deploy target, then:
        // handler = new Handler(address(target));
        // target.grantRole(handler.ADMIN(), ...); // wire admin ghost actor
    }

    // ---- conservation of capital (example; adapt to target accounting) ----
    // function invariant_totalAssetsMatchLiabilitiesPlusEquity() public view {
    //     uint256 assets = handler.TARGET().totalAssets();
    //     uint256 liabilities = handler.TARGET().totalLiabilities();
    //     assertGe(assets, liabilities, "HACVSP: insolvent");
    // }

    // function invariant_ghostFlowMatchesTargetDelta() public view {
    //     assertEq(int256(uint256(handler.TARGET().totalDeposits())), handler.netFlow());
    // }

    // ---- strict access control ----
    // function invariant_unprivilegedCannotMint() public {
    //     vm.prank(handler.USER_1());
    //     vm.expectRevert();
    //     handler.TARGET().mint(handler.USER_1(), 1);
    // }

    // ---- reentrancy-set safety ----
    // function invariant_reentrantNeverDoubleSpends() public view {
    //     assertLe(handler.REENTRANT().reentryBudget(), 3);
    // }
}
