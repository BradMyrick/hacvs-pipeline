// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

contract OldKeywords {
    function old_hash(bytes memory b) external pure returns (bytes32) {
        return sha3(b);
    }

    function old_selfdestruct(address to) external {
        suicide(to);
    }

    function old_throw() external {
        throw;
    }
}
