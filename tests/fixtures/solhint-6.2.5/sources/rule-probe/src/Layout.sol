// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

contract Layout {
    uint256 count;

    uint256 immutable early = late + 1;
    uint256 immutable late = 2;

    function naked() {
        count = count + 1;
    }

    function with_assembly() external pure returns (uint256 out) {
        assembly {
            out := 1
        }
    }

    fallback() external payable {
        count = count + 1;
        count = count + 2;
    }
}
