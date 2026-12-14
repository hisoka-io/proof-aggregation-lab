// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {vm} from "./Vm.sol";
import {Fixture} from "./Fixture.sol";
import {Groth16BatchVerifier} from "../src/Groth16BatchVerifier.sol";

/// The verifier's memory frame and per-member weight loop, with or without the public-input accumulation, so the
/// accumulation's own cost can be read as a difference. Test-only.
contract InputCostProbe is Groth16BatchVerifier {
    constructor(bytes memory vk) Groth16BatchVerifier(vk) {}

    function run(bytes32[] calldata publicInputs, uint256 count, uint256 rho, bool withInputs)
        external
        view
        returns (bool ok)
    {
        uint256 n = nPublic;
        Frame memory f = _frame(count, n);
        uint256 xo;
        assembly ("memory-safe") {
            xo := publicInputs.offset
        }
        ok = true;
        uint256 w = 1;
        for (uint256 i = 0; i < count; ++i) {
            if (withInputs) ok = ok && _inputs(f, xo + i * n * 0x20, n, w);
            w = mulmod(w, rho, R);
        }
    }
}

/// Execution gas of verifyBatch depends only on N: not on which proofs, not on the key's points, not on the verdict.
/// Also measures the cost of the public-input accumulation per member.
contract GasProbeTest is Fixture {
    event log_named_uint(string key, uint256 val);

    Groth16BatchVerifier internal batch;

    function setUp() public {
        load("../fixtures/withdraw/batch.json");
        batch = new Groth16BatchVerifier(vk);
    }

    function gasOf(address target, bytes memory cd) external view returns (uint256 used, bool accepted) {
        (bool ok, bytes memory ret) = target.staticcall(cd);
        used = vm.lastCallGas().gasTotalUsed;
        accepted = ok && ret.length == 32 && abi.decode(ret, (bool));
    }

    function batchGas(Groth16BatchVerifier v, uint256 from, uint256 n) internal view returns (uint256, bool) {
        return this.gasOf(address(v), abi.encodeCall(v.verifyBatch, (proofsOf(from, n), inputsOf(from, n))));
    }

    /// Same group elements, other positions: alpha || -beta || -delta || -gamma || IC_0 || IC_n .. IC_1.
    function permutedKey() internal view returns (bytes memory k) {
        k = new bytes(vk.length);
        uint256 nIc = (vk.length - 896) / 128;
        bytes memory src = vk;
        assembly ("memory-safe") {
            let s := add(src, 0x20)
            let d := add(k, 0x20)
            mcopy(d, s, 384)
            mcopy(add(d, 384), add(s, 640), 256)
            mcopy(add(d, 640), add(s, 384), 256)
            mcopy(add(d, 896), add(s, 896), 128)
            for { let j := 1 } lt(j, nIc) { j := add(j, 1) } {
                mcopy(add(d, add(896, mul(j, 128))), add(s, add(896, mul(sub(nIc, j), 128))), 128)
            }
        }
    }

    /// Every verifier is called once before measuring: the key's data contract is cold in this transaction until
    /// then, and the first EXTCODECOPY of it costs 2,500 more (EIP-2929 cold minus warm).
    function test_gasDependsOnlyOnN() public {
        Groth16BatchVerifier other = new Groth16BatchVerifier(permutedKey());
        require(other.vkHash() != batch.vkHash(), "permuted key equals the key");
        (uint256 cold,) = batchGas(batch, 0, 1);
        (uint256 warm,) = batchGas(batch, 0, 1);
        require(cold == warm + 2500, "cold key read");
        emit log_named_uint("verifyBatch gas, N = 1, key contract cold", cold);
        batchGas(other, 0, 1);
        uint256[6] memory sizes = [uint256(1), 2, 8, 16, 33, 64];
        uint256 compared;
        for (uint256 s = 0; s < 6; ++s) {
            uint256 n = sizes[s];
            (uint256 base, bool ok) = batchGas(batch, 0, n);
            require(ok, "honest batch rejected");
            uint256[2] memory starts = [total - n, (total - n) / 2];
            for (uint256 k = 0; k < 2; ++k) {
                (uint256 g, bool ok2) = batchGas(batch, starts[k], n);
                require(ok2 && g == base, "gas moves with the proofs");
                ++compared;
            }
            (uint256 g2, bool ok3) = batchGas(other, 0, n);
            require(!ok3, "permuted key accepted the batch");
            require(g2 == base, "gas moves with the key or the verdict");
            ++compared;
            emit log_named_uint(string.concat("verifyBatch gas, N = ", vm.toString(n)), base);
        }
        string memory j = vm.readFile("../fixtures/nbls-reference-withdraw/batch.json");
        Groth16BatchVerifier ref = new Groth16BatchVerifier(vm.parseJsonBytes(j, ".vk"));
        bytes memory cd =
            abi.encodeCall(ref.verifyBatch, (vm.parseJsonBytes(j, ".proofs"), vm.parseJsonBytes32Array(j, ".inputs")));
        this.gasOf(address(ref), cd);
        (uint256 gRef, bool okRef) = this.gasOf(address(ref), cd);
        (uint256 gOne,) = batchGas(batch, 0, 1);
        require(okRef && gRef == gOne, "gas moves with an independent key");
        ++compared;
        emit log_named_uint("equal-gas comparisons", compared);
    }

    function test_inputAccumulationCost() public {
        InputCostProbe probe = new InputCostProbe(vk);
        uint256[2] memory sizes = [uint256(16), 64];
        for (uint256 s = 0; s < 2; ++s) {
            uint256 n = sizes[s];
            bytes32[] memory x = inputsOf(0, n);
            uint256 rho = batch.challenge(proofsOf(0, n), x);
            (uint256 withIn, bool ok) = this.gasOf(address(probe), abi.encodeCall(probe.run, (x, n, rho, true)));
            (uint256 without,) = this.gasOf(address(probe), abi.encodeCall(probe.run, (x, n, rho, false)));
            require(ok && withIn > without, "probe");
            emit log_named_uint(string.concat("input accumulation gas, N = ", vm.toString(n)), withIn - without);
            emit log_named_uint(string.concat("  per member, N = ", vm.toString(n)), (withIn - without) / n);
        }
    }
}
