// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {vm} from "./Vm.sol";
import {Fixture} from "./Fixture.sol";
import {Groth16BatchVerifier} from "../src/Groth16BatchVerifier.sol";

/// The verifier with its challenge forced to zero, and its pairing check callable with any rho. Test-only.
contract ZeroChallengeVerifier is Groth16BatchVerifier {
    constructor(bytes memory vk) Groth16BatchVerifier(vk) {}

    function _challenge(bytes calldata, bytes32[] calldata, uint256) internal pure override returns (uint256) {
        return 0;
    }

    function checkWith(bytes calldata proofs, bytes32[] calldata publicInputs, uint256 rho)
        external
        view
        returns (bool)
    {
        return _check(proofs, publicInputs, proofs.length / PROOF_BYTES, rho);
    }
}

/// Each fail-closed path on its own. A failed or empty precompile answer must return false even when a later step
/// would accept: the pairing precompile is mocked to answer 1, so only the verifier's own checks can reject.
contract FailClosedTest is Fixture {
    address internal constant G1ADD = address(0x0b);
    address internal constant G1MSM = address(0x0c);
    address internal constant PAIRING = address(0x0f);

    /// (4, y) with y^2 = 4^3 + 4 over the BLS12-381 base field, EIP-2537 encoding. r times it is not the point at
    /// infinity (checked with affine arithmetic in Python), so it lies on the curve outside the order-r subgroup.
    bytes internal constant OFF_SUBGROUP_G1 = hex"0000000000000000000000000000000000000000000000000000000000000000"
        hex"0000000000000000000000000000000000000000000000000000000000000004"
        hex"000000000000000000000000000000000a989badd40d6212b33cffc3f3763e9b"
        hex"c760f988c9926b26da9dd85e928483446346b8ed00e1de5d5ea93e354abe706c";

    Groth16BatchVerifier internal batch;

    function setUp() public {
        load("../fixtures/withdraw/batch.json");
        batch = new Groth16BatchVerifier(vk);
    }

    function slice(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(add(b, 0x20), from), len)
        }
    }

    function put(bytes memory b, uint256 at, bytes memory v) internal pure {
        for (uint256 k = 0; k < v.length; ++k) {
            b[at + k] = v[k];
        }
    }

    /// Calldata prefixes of the four G1MSM calls of a 2-member batch: r_1 A_1 (one point), the C sum (starts with
    /// C_0), the IC sum (starts with IC_0) and s alpha (starts with alpha).
    function msmPrefixes(bytes memory p, bytes32[] memory x) internal view returns (bytes[4] memory pre) {
        pre[0] = abi.encodePacked(slice(p, 512, 128), batch.challenge(p, x));
        pre[1] = slice(p, 384, 128);
        pre[2] = slice(vk, 896, 128);
        pre[3] = slice(vk, 0, 128);
    }

    function test_mockedPairingAcceptsHonestBatch() public {
        bytes memory p = proofsOf(0, 2);
        bytes32[] memory x = inputsOf(0, 2);
        vm.mockCall(PAIRING, "", abi.encode(uint256(1)));
        require(batch.verifyBatch(p, x), "honest batch under a mocked pairing");
        vm.mockCall(PAIRING, "", abi.encode(uint256(0)));
        require(!batch.verifyBatch(p, x), "pairing answer 0 accepted");
    }

    function test_failedMsmCallRejects() public {
        bytes memory p = proofsOf(0, 2);
        bytes32[] memory x = inputsOf(0, 2);
        bytes[4] memory pre = msmPrefixes(p, x);
        for (uint256 k = 0; k < 4; ++k) {
            vm.clearMockedCalls();
            vm.mockCall(PAIRING, "", abi.encode(uint256(1)));
            vm.mockCallRevert(G1MSM, pre[k], "");
            require(!batch.verifyBatch(p, x), string.concat("failed G1MSM call ignored, site ", vm.toString(k)));
        }
    }

    /// An empty answer or an answer of the wrong length is refused.
    function test_malformedPrecompileAnswerRejects() public {
        bytes memory p = proofsOf(0, 2);
        bytes32[] memory x = inputsOf(0, 2);
        bytes[4] memory pre = msmPrefixes(p, x);
        bytes[2] memory answers = [bytes(""), new bytes(256)];
        for (uint256 a = 0; a < 2; ++a) {
            for (uint256 k = 0; k < 4; ++k) {
                vm.clearMockedCalls();
                vm.mockCall(PAIRING, "", abi.encode(uint256(1)));
                vm.mockCall(G1MSM, pre[k], answers[a]);
                require(
                    !batch.verifyBatch(p, x),
                    string.concat(
                        "G1MSM answer of ", vm.toString(answers[a].length), " bytes accepted, site ", vm.toString(k)
                    )
                );
            }
        }
        vm.clearMockedCalls();
        vm.mockCall(PAIRING, "", "");
        require(!batch.verifyBatch(p, x), "empty pairing answer accepted");
        vm.mockCall(PAIRING, "", abi.encode(uint256(1), uint256(0)));
        require(!batch.verifyBatch(p, x), "64-byte pairing answer accepted");
    }

    function test_offSubgroupPointRejects() public {
        bytes memory pt = OFF_SUBGROUP_G1;
        (bool onCurve, bytes memory sum) = G1ADD.staticcall{gas: 10000}(abi.encodePacked(pt, new bytes(128)));
        require(onCurve && keccak256(sum) == keccak256(pt), "fixture point is not on the curve");
        (bool inGroup,) = G1MSM.staticcall{gas: 20000}(abi.encodePacked(pt, uint256(1)));
        require(!inGroup, "fixture point passes the subgroup check");

        uint256[3] memory at = [uint256(0), 512, 384];
        for (uint256 k = 0; k < 3; ++k) {
            bytes memory p = proofsOf(0, 2);
            put(p, at[k], pt);
            require(
                !batch.verifyBatch(p, inputsOf(0, 2)),
                string.concat("off-subgroup point accepted at ", vm.toString(at[k]))
            );
        }
    }

    /// With rho = 0 every member after member 0 gets weight 0 and is not checked at all; the verifier must refuse.
    function test_zeroChallengeIsRefused() public {
        ZeroChallengeVerifier zero = new ZeroChallengeVerifier(vk);
        bytes memory p = proofsOf(0, 2);
        bytes32[] memory x = inputsOf(0, 2);
        x[18 + 7] = bytes32(uint256(x[18 + 7]) + 1);
        require(zero.checkWith(p, x, 0), "premise: rho = 0 ignores member 1");
        require(!zero.checkWith(p, x, batch.challenge(p, x)), "premise: a real challenge sees member 1");
        require(!zero.verifyBatch(p, x), "zero challenge accepted");
        require(!zero.verifyBatch(proofsOf(0, 1), inputsOf(0, 1)), "zero challenge accepted for one honest proof");
    }

    /// The challenge equals its specification: keccak256(DOMAIN || vkHash || N || h_0 .. h_{N-1}) mod r with
    /// h_i = keccak256(proof_i || inputs_i).
    function test_challengeMatchesSpec() public view {
        require(batch.DOMAIN() == keccak256("proof-aggregation-lab.groth16-bls12-381.batch.v1"), "domain tag");
        uint256[3] memory sizes = [uint256(1), 3, 16];
        for (uint256 s = 0; s < 3; ++s) {
            uint256 n = sizes[s];
            bytes memory hs;
            for (uint256 i = 0; i < n; ++i) {
                hs = abi.encodePacked(hs, keccak256(abi.encodePacked(proofAt(7 + i), inputsAt(7 + i))));
            }
            uint256 want = uint256(keccak256(abi.encodePacked(batch.DOMAIN(), batch.vkHash(), n, hs))) % R;
            require(batch.challenge(proofsOf(7, n), inputsOf(7, n)) == want, "challenge differs from its spec");
        }
    }
}
