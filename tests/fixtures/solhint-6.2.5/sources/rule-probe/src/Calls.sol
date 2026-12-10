// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

contract Calls {
    mapping(address => uint256) private shares;

    function unchecked_call(address payable to) external {
        to.call("");
    }

    function checked_call(address to) external {
        (bool ok, ) = to.delegatecall("");
        require(ok);
    }

    function unchecked_send(address payable to) external {
        to.send(1 ether);
    }

    function checked_send(address payable to) external {
        require(to.send(1 ether));
    }

    function two_sends(address payable a, address payable b) external {
        a.send(1 ether);
        b.send(1 ether);
    }

    function state_after_transfer(address payable to) external {
        uint256 amount = shares[to];
        to.transfer(amount);
        shares[to] = 0;
    }

    function call_with_value(address payable to) external {
        to.call.value(1 ether)("");
    }
}
