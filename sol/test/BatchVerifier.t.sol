// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {vm} from "./Vm.sol";
import {Fixture} from "./Fixture.sol";
import {Groth16BatchVerifier} from "../src/Groth16BatchVerifier.sol";
import {WithdrawVerifier} from "../src/baseline/WithdrawVerifier.sol";

contract BatchVerifierTest is Fixture {
    Groth16BatchVerifier internal batch;
    WithdrawVerifier internal single;

    function setUp() public {
        load("../fixtures/withdraw/batch.json");
        batch = new Groth16BatchVerifier(vk);
        single = new WithdrawVerifier();
    }

    function test_keyLayout() public view {
        require(batch.nPublic() == 18, "nPublic");
        require(batch.vkHash() == keccak256(vk), "vkHash");
        require(keccak256(batch.vkData().code) == keccak256(abi.encodePacked(hex"00", vk)), "stored key");
    }

    function test_everySingleProofVerifiesAlone() public view {
        for (uint256 i = 0; i < total; ++i) {
            require(single.verify(proofAt(i), inputsAt(i)), "single verify");
        }
    }

    function test_acceptsEveryPrefixUpTo64() public view {
        for (uint256 n = 1; n <= total; ++n) {
            require(batch.verifyBatch(proofsOf(0, n), inputsOf(0, n)), "honest prefix rejected");
        }
    }

    function test_acceptsSlidingWindows() public view {
        for (uint256 from = 1; from + 8 <= total; from += 7) {
            require(batch.verifyBatch(proofsOf(from, 8), inputsOf(from, 8)), "honest window rejected");
        }
    }

    function test_rejectsTamperedMemberAtEachPosition() public view {
        uint256 n = 16;
        bytes memory p = proofsOf(0, n);
        bytes32[] memory x = inputsOf(0, n);
        uint256[4] memory offsets = [uint256(100), 300, 500, 0];
        for (uint256 i = 0; i < n; ++i) {
            // A, B, C of member i
            for (uint256 k = 0; k < 3; ++k) {
                uint256 at = i * 512 + offsets[k];
                p[at] = bytes1(uint8(p[at]) ^ 1);
                require(!batch.verifyBatch(p, x), "tampered proof accepted");
                p[at] = bytes1(uint8(p[at]) ^ 1);
            }
            // public input 7 (the withdraw value) of member i
            x[i * 18 + 7] = bytes32(uint256(x[i * 18 + 7]) + 1);
            require(!batch.verifyBatch(p, x), "tampered input accepted");
            x[i * 18 + 7] = bytes32(uint256(x[i * 18 + 7]) - 1);
        }
        require(batch.verifyBatch(p, x), "restored batch rejected");
    }

    function test_rejectsSwappedInputs() public view {
        bytes memory p = proofsOf(0, 2);
        bytes32[] memory x = inputsOf(0, 2);
        for (uint256 j = 0; j < 18; ++j) {
            (x[j], x[18 + j]) = (x[18 + j], x[j]);
        }
        require(!batch.verifyBatch(p, x), "swapped inputs accepted");
    }

    function test_rejectsShape() public view {
        bytes memory p = proofsOf(0, 2);
        bytes32[] memory x = inputsOf(0, 2);
        require(!batch.verifyBatch(new bytes(0), new bytes32[](0)), "empty batch accepted");
        require(!batch.verifyBatch(p, inputsOf(0, 1)), "too few inputs accepted");
        require(!batch.verifyBatch(proofsOf(0, 1), x), "too many inputs accepted");
        bytes memory cut = new bytes(1023);
        for (uint256 i = 0; i < 1023; ++i) {
            cut[i] = p[i];
        }
        require(!batch.verifyBatch(cut, x), "short proof bytes accepted");
        require(batch.challenge(cut, x) == 0, "challenge of a refused shape");
    }

    function test_rejectsBatchAboveMax() public view {
        uint256 n = batch.MAX_BATCH() + 1;
        bytes memory p = new bytes(n * 512);
        bytes32[] memory x = new bytes32[](n * 18);
        for (uint256 i = 0; i < n; ++i) {
            for (uint256 b = 0; b < 512; ++b) {
                p[i * 512 + b] = allProofs[(i % total) * 512 + b];
            }
            for (uint256 j = 0; j < 18; ++j) {
                x[i * 18 + j] = allInputs[(i % total) * 18 + j];
            }
        }
        require(!batch.verifyBatch(p, x), "oversized batch accepted");
    }

    /// x and x + R are the same scalar to the MSM; the verifier must refuse the second encoding.
    function test_rejectsInputAtOrAboveR() public view {
        bytes memory p = proofsOf(0, 2);
        bytes32[] memory x = inputsOf(0, 2);
        x[18 + 7] = bytes32(uint256(x[18 + 7]) + R);
        require(!batch.verifyBatch(p, x), "aliased input accepted");
    }

    /// The same batch under another verifying key (the withdraw key committed in noir-groth16-bls12-381) gets another
    /// challenge and is rejected; that key's own committed proof verifies as a batch of one.
    function test_challengeBindsKey() public {
        string memory j = vm.readFile("../fixtures/nbls-reference-withdraw/batch.json");
        Groth16BatchVerifier otherBatch = new Groth16BatchVerifier(vm.parseJsonBytes(j, ".vk"));
        bytes memory p = proofsOf(0, 4);
        bytes32[] memory x = inputsOf(0, 4);
        require(otherBatch.vkHash() != batch.vkHash(), "keys equal");
        require(otherBatch.challenge(p, x) != batch.challenge(p, x), "challenge ignores the key");
        require(!otherBatch.verifyBatch(p, x), "batch accepted under a foreign key");
        require(
            otherBatch.verifyBatch(vm.parseJsonBytes(j, ".proofs"), vm.parseJsonBytes32Array(j, ".inputs")),
            "reference proof rejected"
        );
    }

    /// Every byte of every proof and every public input moves the challenge.
    function testFuzz_challengeBindsEveryByte(uint256 where, uint8 mask) public view {
        vm.assume(mask != 0);
        uint256 n = 3;
        bytes memory p = proofsOf(5, n);
        bytes32[] memory x = inputsOf(5, n);
        uint256 base = batch.challenge(p, x);
        uint256 span = n * 512 + n * 18 * 32;
        where = where % span;
        if (where < n * 512) {
            p[where] = bytes1(uint8(p[where]) ^ mask);
        } else {
            uint256 k = where - n * 512;
            x[k / 32] = bytes32(uint256(x[k / 32]) ^ (uint256(mask) << (8 * (31 - (k % 32)))));
        }
        require(batch.challenge(p, x) != base, "challenge unchanged");
    }

    /// One flipped bit anywhere in a batch of four makes it fail.
    function testFuzz_rejectsAnyFlippedBit(uint256 where, uint8 bit) public view {
        uint256 n = 4;
        bytes memory p = proofsOf(20, n);
        bytes32[] memory x = inputsOf(20, n);
        uint256 span = n * 512 + n * 18 * 32;
        where = where % span;
        uint8 mask = uint8(1) << (bit % 8);
        if (where < n * 512) {
            p[where] = bytes1(uint8(p[where]) ^ mask);
        } else {
            uint256 k = where - n * 512;
            x[k / 32] = bytes32(uint256(x[k / 32]) ^ (uint256(mask) << (8 * (31 - (k % 32)))));
        }
        require(!batch.verifyBatch(p, x), "flipped bit accepted");
    }

    /// Differential: a random batch with members drawn from the fixture, some of them given another member's inputs,
    /// is accepted by the batch verifier exactly when the single verifier accepts every member.
    function testFuzz_agreesWithSingleVerifier(uint256 seed) public view {
        uint256 n = 1 + (seed % 12);
        uint256[] memory idx = new uint256[](n);
        for (uint256 k = 0; k < n; ++k) {
            idx[k] = uint256(keccak256(abi.encode(seed, k))) % total;
        }
        (bytes memory p, bytes32[] memory x) = pick(idx);
        bool corrupt = (seed >> 128) % 2 == 1;
        if (corrupt) {
            uint256 victim = (seed >> 64) % n;
            uint256 donor = (idx[victim] + 1 + ((seed >> 32) % (total - 1))) % total;
            for (uint256 j = 0; j < 18; ++j) {
                x[victim * 18 + j] = allInputs[donor * 18 + j];
            }
        }
        bool allSingle = true;
        for (uint256 k = 0; k < n; ++k) {
            bytes memory pk = new bytes(512);
            bytes32[] memory xk = new bytes32[](18);
            for (uint256 b = 0; b < 512; ++b) {
                pk[b] = p[k * 512 + b];
            }
            for (uint256 j = 0; j < 18; ++j) {
                xk[j] = x[k * 18 + j];
            }
            allSingle = allSingle && single.verify(pk, xk);
        }
        require(allSingle == !corrupt, "fixture premise");
        require(batch.verifyBatch(p, x) == allSingle, "batch and single verdicts differ");
    }
}
