// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {vm} from "./Vm.sol";
import {Fixture} from "./Fixture.sol";
import {Groth16BatchVerifier} from "../src/Groth16BatchVerifier.sol";
import {WithdrawVerifier} from "../src/baseline/WithdrawVerifier.sol";

/// Execution gas of verifyBatch for N = 1..64 and of the single verifier for each of the 64 proofs: the gas the
/// callee's frame used, read with forge's lastCallGas() right after the call (the same figure forge's trace shows).
/// Each measurement runs in its own external frame (this.measure*) with prebuilt calldata. Requires the gas and the
/// deployed runtime code the eth_simulateV1 runs place by state override to equal the committed
/// ../results/forge-gas.json and ../results/runtime.json; with PAL_WRITE_RESULTS=1 it rewrites them instead, so a
/// test run never changes the committed results by accident.
contract GasCurveTest is Fixture {
    function measure(address target, bytes memory cd) internal view returns (uint256 used, bool ok) {
        bytes memory ret;
        (ok, ret) = target.staticcall(cd);
        used = vm.lastCallGas().gasTotalUsed;
        ok = ok && ret.length == 32 && abi.decode(ret, (bool));
    }

    Groth16BatchVerifier internal batch;
    WithdrawVerifier internal single;

    function measureSingle(uint256 i) external view returns (uint256 used) {
        bool ok;
        (used, ok) = measure(address(single), abi.encodeCall(single.verify, (proofAt(i), inputsAt(i))));
        require(ok, "single rejected");
    }

    function measureBatch(uint256 n) external view returns (uint256 used, uint256 calldataBytes) {
        bytes memory cd = abi.encodeCall(batch.verifyBatch, (proofsOf(0, n), inputsOf(0, n)));
        bool ok;
        (used, ok) = measure(address(batch), cd);
        require(ok, "batch rejected");
        calldataBytes = cd.length;
    }

    function test_gasCurve() public {
        load("../fixtures/withdraw/batch.json");
        batch = new Groth16BatchVerifier(vk);
        single = new WithdrawVerifier();
        require(Groth16BatchVerifier.verifyBatch.selector == 0x9e3f2a2c, "verifyBatch selector");
        require(WithdrawVerifier.verify.selector == 0xea50d0e4, "verify selector");

        string memory singles = "";
        for (uint256 i = 0; i < total; ++i) {
            uint256 used = this.measureSingle(i);
            singles = string.concat(singles, i == 0 ? "" : ",", vm.toString(used));
        }
        string memory rows = "";
        for (uint256 n = 1; n <= total; ++n) {
            (uint256 used, uint256 cdLen) = this.measureBatch(n);
            rows = string.concat(
                rows,
                n == 1 ? "" : ",\n  ",
                '{"n": ',
                vm.toString(n),
                ', "gas": ',
                vm.toString(used),
                ', "calldataBytes": ',
                vm.toString(cdLen),
                "}"
            );
        }
        string memory gasJson = string.concat(
            '{"tool": "forge test, evm_version prague", "what": "callee frame gas, lastCallGas().gasTotalUsed",\n',
            ' "single": [',
            singles,
            "],\n",
            ' "batch": [\n  ',
            rows,
            "\n ]\n}\n"
        );
        string memory runtimeJson = string.concat(
            '{"batchVerifier": {"address": "',
            vm.toString(address(batch)),
            '", "code": "',
            vm.toString(address(batch).code),
            '"},\n "vkData": {"address": "',
            vm.toString(batch.vkData()),
            '", "code": "',
            vm.toString(batch.vkData().code),
            '"},\n "singleVerifier": {"address": "',
            vm.toString(address(single)),
            '", "code": "',
            vm.toString(address(single).code),
            '"}}\n'
        );
        if (vm.envOr("PAL_WRITE_RESULTS", false)) {
            vm.writeFile("../results/forge-gas.json", gasJson);
            vm.writeFile("../results/runtime.json", runtimeJson);
            return;
        }
        require(
            keccak256(bytes(vm.readFile("../results/forge-gas.json"))) == keccak256(bytes(gasJson)),
            "gas differs from results/forge-gas.json (PAL_WRITE_RESULTS=1 rewrites it; then git diff)"
        );
        require(
            keccak256(bytes(vm.readFile("../results/runtime.json"))) == keccak256(bytes(runtimeJson)),
            "runtime code differs from results/runtime.json (PAL_WRITE_RESULTS=1 rewrites it; then git diff)"
        );
    }
}
