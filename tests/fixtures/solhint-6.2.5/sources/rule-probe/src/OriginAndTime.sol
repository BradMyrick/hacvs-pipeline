// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

contract OriginAndTime {
    function uses_origin(address to) external view returns (bool) {
        return tx.origin == to;
    }

    function uses_timestamp() external view returns (uint256) {
        return block.timestamp;
    }

    function uses_now() external view returns (uint256) {
        return now;
    }

    function uses_blockhash(uint256 height) external view returns (bytes32) {
        return block.blockhash(height);
    }
}
