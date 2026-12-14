// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

/// @title A synthetic target for a bytecode analyzer: an owner set by anyone,
///         a call whose result is discarded, and a contract that destroys itself.
contract MythProbe {
    address public owner;
    uint256 public total;

    function setOwner(address next) external {
        owner = next;
    }

    function push(address payable to) external {
        to.send(1 ether);
        (bool ok, ) = to.call{value: 2 ether}("");
        ok;
    }

    function add(uint256 a) external {
        total = total + a;
    }

    function destroy(address payable to) external {
        selfdestruct(to);
    }
}
