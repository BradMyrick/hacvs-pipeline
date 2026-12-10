// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

/* solhint_disable not-rely-on-time */

contract Directives {
    uint256 private last;

    function uses_origin(address to) external view returns (bool) {
        // solhint_disable-next-line avoid-tx-origin
        return tx.origin == to;
    }

    function sends_eth(address payable to) external {
        to.send(1 ether); // solhint_disable-line
    }

    function uses_timestamp() external {
        last = block.timestamp;
    }

    function uses_now() external view returns (uint256) {
        return now;
        // solhint_disable-previous-line not-rely-on-time
    }

    // solhint_disable avoid-tx-origin
    function silenced_region(address to) external view returns (bool) {
        return tx.origin == to;
    }
    // solhint_enable avoid-tx-origin

    function still_reported(address to) external view returns (bool) {
        return tx.origin == to;
    }
}
