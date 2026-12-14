// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {vm} from "./Vm.sol";
import {Fixture} from "./Fixture.sol";
import {Groth16BatchVerifier} from "../src/Groth16BatchVerifier.sol";
import {WithdrawVerifier} from "../src/baseline/WithdrawVerifier.sol";

/// The same batch verifier with a challenge that leaves out the public inputs. Test-only: it exists to show why the
/// real challenge must cover them.
contract InputBlindBatchVerifier is Groth16BatchVerifier {
    constructor(bytes memory vk) Groth16BatchVerifier(vk) {}

    function _challenge(bytes calldata proofs, bytes32[] calldata, uint256 count)
        internal
        view
        override
        returns (uint256)
    {
        return uint256(keccak256(abi.encodePacked(DOMAIN, vkHash, count, proofs))) % R;
    }
}

/// With weights fixed before the public inputs, a prover keeps sum_i r_i x_ij and moves the inputs anywhere:
/// add t to member a's input j and subtract r_a t / r_b from member b's. Every member is then false. The same attack,
/// run against each verifier with that verifier's own challenge, succeeds on the input-blind one and fails on the
/// full-statement one, whose challenge moves with the inputs.
contract ForgeryTest is Fixture {
    Groth16BatchVerifier internal batch;
    InputBlindBatchVerifier internal blind;
    WithdrawVerifier internal single;

    function setUp() public {
        load("../fixtures/withdraw/batch.json");
        batch = new Groth16BatchVerifier(vk);
        blind = new InputBlindBatchVerifier(vk);
        single = new WithdrawVerifier();
    }

    function forge_(
        Groth16BatchVerifier target_,
        bytes memory p,
        bytes32[] memory x,
        uint256 a,
        uint256 b,
        uint256 j,
        uint256 target
    ) internal view returns (bytes32[] memory f) {
        uint256 rho = target_.challenge(p, x);
        require(rho != 0, "zero challenge");
        uint256 ra = 1;
        uint256 rb = 1;
        for (uint256 i = 0; i < a; ++i) {
            ra = mulmod(ra, rho, R);
        }
        for (uint256 i = 0; i < b; ++i) {
            rb = mulmod(rb, rho, R);
        }
        f = new bytes32[](x.length);
        for (uint256 k = 0; k < x.length; ++k) {
            f[k] = x[k];
        }
        uint256 xa = uint256(x[a * nPub + j]);
        uint256 t = addmod(target, R - xa, R);
        // r_a * t + r_b * d = 0  =>  d = -r_a * t / r_b
        uint256 d = R - mulmod(mulmod(ra, t, R), invMod(rb), R);
        f[a * nPub + j] = bytes32(target);
        f[b * nPub + j] = bytes32(addmod(uint256(x[b * nPub + j]), d, R));
    }

    /// Member 0's withdraw value (public input 7) becomes 10^24; member 1's absorbs the difference.
    function test_inputBlindChallengeIsForgeable() public view {
        bytes memory p = proofsOf(0, 2);
        bytes32[] memory x = inputsOf(0, 2);
        require(batch.verifyBatch(p, x) && blind.verifyBatch(p, x), "honest batch rejected");
        bytes32[] memory f = forge_(blind, p, x, 0, 1, 7, 1e24);
        require(uint256(f[7]) == 1e24, "forged value");
        require(!single.verify(proofAt(0), slice(f, 0)), "forged member 0 verifies alone");
        require(!single.verify(proofAt(1), slice(f, 1)), "forged member 1 verifies alone");
        require(blind.challenge(p, f) == blind.challenge(p, x), "input-blind challenge moved");
        require(blind.verifyBatch(p, f), "input-blind verifier rejected the forgery");
        bytes32[] memory g = forge_(batch, p, x, 0, 1, 7, 1e24);
        require(!single.verify(proofAt(0), slice(g, 0)), "forged member 0 verifies alone");
        require(batch.challenge(p, g) != batch.challenge(p, x), "full-statement challenge did not move");
        require(!batch.verifyBatch(p, g), "full-statement verifier accepted the forgery");
    }

    /// Any input coordinate, any target value, any pair of members of a batch of four.
    function testFuzz_inputBlindForgeryAnyCoordinate(uint256 j, uint256 target, uint256 a, uint256 b) public view {
        uint256 n = 4;
        j = j % 18;
        target = target % R;
        a = a % n;
        b = b % n;
        vm.assume(a != b);
        bytes memory p = proofsOf(8, n);
        bytes32[] memory x = inputsOf(8, n);
        vm.assume(uint256(x[a * nPub + j]) != target);
        require(blind.verifyBatch(p, forge_(blind, p, x, a, b, j, target)), "input-blind verifier rejected the forgery");
        require(!batch.verifyBatch(p, forge_(batch, p, x, a, b, j, target)), "full-statement verifier accepted the forgery");
    }

    function slice(bytes32[] memory f, uint256 m) internal view returns (bytes32[] memory s) {
        s = new bytes32[](nPub);
        for (uint256 j = 0; j < nPub; ++j) {
            s[j] = f[m * nPub + j];
        }
    }
}
