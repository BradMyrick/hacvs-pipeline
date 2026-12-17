// SPDX-License-Identifier: MIT
pragma solidity >=0.8.20;

/// The control of the compiler check: two faults, each of which a tool is known to report.
contract Probe {
    /// Mythril: an integer overflow (SWC-101).
    function addUnchecked(uint256 a, uint256 b) external pure returns (uint256) {
        unchecked { return a + b; }
    }

    /// slither: suicidal. Mythril: an unprotected selfdestruct (SWC-106).
    function destroy() external {
        selfdestruct(payable(msg.sender));
    }
}
