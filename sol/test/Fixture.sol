// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {vm} from "./Vm.sol";

/// Loads a fixture written by scripts/sol_fixture.py and cuts batches out of it.
contract Fixture {
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    bytes internal vk;
    bytes internal allProofs;
    bytes32[] internal allInputs;
    uint256 internal nPub;
    uint256 internal total;

    function load(string memory path) internal {
        string memory j = vm.readFile(path);
        vk = vm.parseJsonBytes(j, ".vk");
        allProofs = vm.parseJsonBytes(j, ".proofs");
        allInputs = vm.parseJsonBytes32Array(j, ".inputs");
        nPub = vm.parseJsonUint(j, ".nPublic");
        total = vm.parseJsonUint(j, ".count");
        require(allProofs.length == total * 512 && allInputs.length == total * nPub, "fixture shape");
    }

    function proofsOf(uint256 from, uint256 count) internal view returns (bytes memory p) {
        bytes memory all = allProofs;
        p = new bytes(count * 512);
        assembly ("memory-safe") {
            mcopy(add(p, 0x20), add(add(all, 0x20), mul(from, 512)), mul(count, 512))
        }
    }

    function inputsOf(uint256 from, uint256 count) internal view returns (bytes32[] memory x) {
        bytes32[] memory all = allInputs;
        uint256 n = nPub;
        x = new bytes32[](count * n);
        assembly ("memory-safe") {
            mcopy(add(x, 0x20), add(add(all, 0x20), mul(mul(from, n), 0x20)), mul(mul(count, n), 0x20))
        }
    }

    function proofAt(uint256 i) internal view returns (bytes memory) {
        return proofsOf(i, 1);
    }

    function inputsAt(uint256 i) internal view returns (bytes32[] memory) {
        return inputsOf(i, 1);
    }

    /// Batch of the given fixture members, in the given order.
    function pick(uint256[] memory idx) internal view returns (bytes memory p, bytes32[] memory x) {
        p = new bytes(idx.length * 512);
        x = new bytes32[](idx.length * nPub);
        for (uint256 k = 0; k < idx.length; ++k) {
            for (uint256 b = 0; b < 512; ++b) {
                p[k * 512 + b] = allProofs[idx[k] * 512 + b];
            }
            for (uint256 j = 0; j < nPub; ++j) {
                x[k * nPub + j] = allInputs[idx[k] * nPub + j];
            }
        }
    }

    function invMod(uint256 a) internal view returns (uint256 r) {
        (bool ok, bytes memory out) = address(5).staticcall(abi.encode(uint256(32), uint256(32), uint256(32), a, R - 2, R));
        require(ok && out.length == 32, "modexp");
        r = abi.decode(out, (uint256));
    }
}
