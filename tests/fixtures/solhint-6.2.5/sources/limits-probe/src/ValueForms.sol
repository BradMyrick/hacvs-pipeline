// SPDX-License-Identifier: UNLICENSED
pragma solidity >=0.8.28 <0.9.0;

contract ValueForms {
    uint256 private balance;

    function brace_value_as_a_statement(address payable to) external {
        to.call{value: 1 ether}("");
    }

    function brace_value_assigned(address payable to) external {
        (bool ok, ) = to.call{value: 1 ether}("");
        ok;
    }

    function brace_value_then_state(address payable to) external {
        (bool ok, ) = to.call{value: 1 ether}("");
        balance = ok ? 1 : 0;
    }

    function dot_value_as_a_statement(address payable to) external {
        to.call.value(1 ether)("");
    }

    function brace_value_to_self_deposit(address payable to) external {
        (bool ok, ) = to.call{value: address(this).balance}("");
        balance = ok ? 1 : 0;
    }
}
