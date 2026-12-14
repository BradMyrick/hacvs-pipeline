pragma solidity >=0.8.28 <0.9.0;

interface Vm {
    function skip(bool) external;
}

contract SkipTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function test_PassA() public pure {}

    function test_SkipsOnPurpose() public {
        vm.skip(true);
    }
}
