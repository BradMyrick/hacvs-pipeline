pragma solidity >=0.8.28 <0.9.0;

contract FailingTest {
    function test_Fails() public pure {
        revert("no");
    }
}
