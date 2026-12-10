// SPDX-License-Identifier: MIT
pragma solidity >=0.8.28 <0.9.0;

/// @title A synthetic target for linters: style faults, and patterns a
///        security analyzer looks for.
contract LintProbe {
    address public Owner;
    uint256 private unused_state;
    mapping(address => uint256) public balanceOf;

    event Withdrawn(address indexed who, uint256 amount);

    function unchecked_math(uint256 a) external pure returns (uint256) {
        unchecked {
            return a - 1;
        }
    }

    function sends_eth(address payable to) external {
        to.send(1 ether);
    }

    function relies_on_origin(address to) external {
        require(tx.origin == msg.sender);
        (bool ok, ) = to.call{value: address(this).balance}("");
        unused_state = ok ? 1 : 0;
    }

    function withdraw(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        emit Withdrawn(msg.sender, amount);
        require(ok, "send failed");
    }
}
