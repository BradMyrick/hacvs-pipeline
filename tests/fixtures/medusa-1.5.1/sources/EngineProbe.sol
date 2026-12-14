// SPDX-License-Identifier: MIT
pragma solidity >=0.8.28 <0.9.0;

/// @title A synthetic target for the fuzzing engines. It has a property that
///        holds, one a fuzzer can break, and an assertion it can trip. No
///        client, no protocol.
contract EngineProbeSafe {
    mapping(address => uint256) public balanceOf;
    uint256 public total;

    event Deposited(address indexed who, uint256 amount);

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        total += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// Holds: the total is the sum of the balances, so it never sits below one.
    function property_totalNeverBelowABalance() public view returns (bool) {
        return total >= balanceOf[msg.sender];
    }
}

contract EngineProbe is EngineProbeSafe {
    uint8 public flag;

    function setFlag(uint8 newFlag) external {
        flag = newFlag;
    }

    function trip(uint256 x) external {
        assert(x < 10);
    }

    /// Breaks: setFlag(7), then this returns false.
    function property_flagIsNeverSeven() public view returns (bool) {
        return flag != 7;
    }
}
