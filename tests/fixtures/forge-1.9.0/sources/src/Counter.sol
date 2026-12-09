// SPDX-License-Identifier: MIT
pragma solidity >=0.8.28 <0.9.0;

interface IRegistry {
    function setFee(uint256) external;
}

library MathLib {
    function add(uint256 a, uint256 b) external pure returns (uint256) {
        return a + b;
    }
}

contract Counter {
    uint256 public number;
    address public owner;
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN");
    uint256[49] __gap;
    uint256 public total;
    mapping(address => bool) public operators;
    error Unauthorized();

    event OperatorSet(address indexed who, bool value);

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOperator() {
        require(operators[msg.sender], "not operator");
        _;
    }

    function setNumber(uint256 newNumber) external {
        require(msg.sender == owner, "not owner");
        number = newNumber;
    }

    function setTotal(uint256 t) external {
        if (msg.sender != owner) revert Unauthorized();
        total = t;
    }

    function increment() external {
        number = number + 1;
    }

    function adminOnly(uint256 v) external {
        require(hasRole(ADMIN_ROLE, msg.sender), "no role");
        total = v;
    }

    function viaCheck(uint256 v) external {
        _checkOwner();
        total = v;
    }

    function viaModifier(uint256 v) external onlyOperator {
        total = v;
    }

    function originGuarded(uint256 v) external {
        require(tx.origin == owner, "origin");
        total = v;
    }

    function open(address who) external {
        operators[who] = true;
        emit OperatorSet(who, true);
    }

    function viewy() external view returns (uint256) {
        return number;
    }

    function hasRole(bytes32 role, address account) internal view returns (bool) {
        role;
        account;
        return false;
    }

    function _checkOwner() internal view {
        require(msg.sender == owner, "not owner");
    }
}
