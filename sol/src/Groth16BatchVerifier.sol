// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// Batch verifier for Groth16 proofs on BLS12-381 that share one verifying key, through the EIP-2537 precompiles
/// (0x0c G1MSM, 0x0f PAIRING_CHECK).
///
/// N proofs (A_i, B_i, C_i) with public inputs x_i are checked by one pairing check of N + 3 pairs:
///   prod_i e(r_i A_i, B_i) * e(s alpha, -beta) * e(sum_i r_i vk_x_i, -gamma) * e(sum_i r_i C_i, -delta) == 1
/// with r_i = rho^i (so r_0 = 1), s = sum_i r_i, and vk_x_i = IC_0 + sum_j x_ij IC_j. The public-input term is one MSM
/// over the key's IC points for the whole batch: sum_i r_i vk_x_i = s IC_0 + sum_j (sum_i r_i x_ij) IC_j.
///
/// rho is a Fiat-Shamir challenge over the full statement: a domain tag, the hash of the verifying key, N, and for
/// every member its proof bytes and all of its public inputs. If any member is false, the check passes only when rho
/// is a root of a nonzero polynomial of degree below N, so each challenge a prover tries succeeds with probability
/// below N / R. A challenge that leaves out the public inputs lets a prover pick inputs after seeing the weights,
/// which breaks this argument; test/Forgery.t.sol shows the resulting forgery against such a variant.
///
/// Fails closed: an empty batch, more than MAX_BATCH members, a proof length that is not a multiple of 512, a public
/// input count other than N * nPublic, an input at or above R, a malformed or off-subgroup point (the precompiles
/// reject it), a zero challenge and an absent precompile all return false. Each precompile call gets its EIP-2537
/// price as its gas limit.
contract Groth16BatchVerifier {
    /// BLS12-381 scalar field order.
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 public constant PROOF_BYTES = 512;
    uint256 public constant MAX_BATCH = 128;
    bytes32 public constant DOMAIN = keccak256("proof-aggregation-lab.groth16-bls12-381.batch.v1");

    /// Verifying key layout (EIP-2537 encoding): alpha (G1, 128) || -beta (G2, 256) || -gamma (G2, 256) ||
    /// -delta (G2, 256) || IC_0 .. IC_n (G1, 128 each).
    uint256 internal constant VK_FIXED_BYTES = 896;
    uint256 internal constant G1_MUL_GAS = 12000;

    /// EIP-2537 G1MSM discounts for k = 1..128 (multiplier 1000), two bytes each; k > 128 uses 519.
    bytes internal constant G1_MSM_DISCOUNT =
        hex"03e803b50350031d02fc02ee02e202d802cf02c802c102ba02b402af02aa02a502a1029d029902950292028e028b0288"
        hex"028502820280027d027b0278027602730271026f026d026b026902670265026302610260025e025c025b025902570256"
        hex"0254025302510250024f024d024c024a02490248024602450244024302410240023f023e023d023c023a023902380237"
        hex"0236023502340233023202310230022f022e022d022c022b022a02290228022702260225022402230223022202210220"
        hex"021f021e021d021c021c021b021a0219021802180217021602150214021402130212021102100210020f020e020d020d"
        hex"020c020b020a020a0209020802080207";

    /// Holds the verifying key as code: a STOP byte, then the key. Written once by the constructor.
    address public immutable vkData;
    bytes32 public immutable vkHash;
    uint256 public immutable nPublic;
    uint256 internal immutable vkBytes;

    error MalformedKey(uint256 length);
    error KeyStoreFailed();

    constructor(bytes memory vk) {
        if (vk.length < VK_FIXED_BYTES + 256 || (vk.length - VK_FIXED_BYTES) % 128 != 0) revert MalformedKey(vk.length);
        uint256 len = vk.length;
        nPublic = (len - VK_FIXED_BYTES) / 128 - 1;
        vkBytes = len;
        vkHash = keccak256(vk);
        bytes memory init = abi.encodePacked(hex"61", uint16(len + 1), hex"80600a3d393df300", vk);
        address data;
        assembly ("memory-safe") {
            data := create(0, add(init, 0x20), mload(init))
        }
        if (data == address(0) || data.code.length != len + 1) revert KeyStoreFailed();
        vkData = data;
    }

    /// @param proofs N proofs back to back, each A (G1, 128 bytes) || B (G2, 256) || C (G1, 128), EIP-2537 encoding.
    /// @param publicInputs N * nPublic field elements below R, member by member.
    /// @return ok true only if every member verifies, except with the probability stated above.
    function verifyBatch(bytes calldata proofs, bytes32[] calldata publicInputs) external view returns (bool ok) {
        uint256 count = _batchSize(proofs, publicInputs);
        if (count == 0) return false;
        uint256 rho = _challenge(proofs, publicInputs, count);
        if (rho == 0) return false;
        return _check(proofs, publicInputs, count, rho);
    }

    /// The Fiat-Shamir challenge verifyBatch uses for this batch (0 for a batch it refuses by shape).
    function challenge(bytes calldata proofs, bytes32[] calldata publicInputs) external view returns (uint256) {
        uint256 count = _batchSize(proofs, publicInputs);
        if (count == 0) return 0;
        return _challenge(proofs, publicInputs, count);
    }

    function _batchSize(bytes calldata proofs, bytes32[] calldata publicInputs) internal view returns (uint256) {
        uint256 len = proofs.length;
        if (len == 0 || len % PROOF_BYTES != 0) return 0;
        uint256 count = len / PROOF_BYTES;
        if (count > MAX_BATCH || publicInputs.length != count * nPublic) return 0;
        return count;
    }

    /// rho = keccak256(DOMAIN || vkHash || N || h_0 || ... || h_{N-1}) mod R, h_i = keccak256(proof_i || inputs_i).
    function _challenge(bytes calldata proofs, bytes32[] calldata publicInputs, uint256 count)
        internal
        view
        virtual
        returns (uint256 rho)
    {
        uint256 n = nPublic;
        bytes32 key = vkHash;
        bytes32 domain = DOMAIN;
        assembly ("memory-safe") {
            let t := mload(0x40)
            mstore(t, domain)
            mstore(add(t, 0x20), key)
            mstore(add(t, 0x40), count)
            let member := add(t, add(0x60, mul(count, 0x20)))
            let inBytes := mul(n, 0x20)
            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                calldatacopy(member, add(proofs.offset, mul(i, PROOF_BYTES)), PROOF_BYTES)
                calldatacopy(add(member, PROOF_BYTES), add(publicInputs.offset, mul(i, inBytes)), inBytes)
                mstore(add(t, add(0x60, mul(i, 0x20))), keccak256(member, add(PROOF_BYTES, inBytes)))
            }
            rho := mod(keccak256(t, add(0x60, mul(count, 0x20))), R)
        }
    }

    function _g1MsmGas(uint256 k) internal pure returns (uint256) {
        uint256 d = 519;
        if (k <= 128) {
            bytes memory table = G1_MSM_DISCOUNT;
            d = (uint256(uint8(table[2 * (k - 1)])) << 8) | uint256(uint8(table[2 * (k - 1) + 1]));
        }
        return (k * G1_MUL_GAS * d) / 1000;
    }

    /// Memory frame of one check: the key, the weighted input sums X_1..X_n, the pairing input (N + 3 pairs of 384
    /// bytes), the MSM input and a 160-byte scratch slot.
    struct Frame {
        uint256 vk;
        uint256 xs;
        uint256 pairs;
        uint256 msm;
        uint256 scratch;
    }

    function _frame(uint256 count, uint256 n) internal view returns (Frame memory f) {
        uint256 vkLen = vkBytes;
        uint256 msmLen = count > n + 1 ? count : n + 1;
        address data = vkData;
        uint256 base;
        assembly ("memory-safe") {
            base := mload(0x40)
            mstore(0x40, add(base, add(add(add(vkLen, mul(n, 0x20)), mul(add(count, 3), 384)), add(mul(msmLen, 160), 160))))
            extcodecopy(data, base, 1, vkLen)
            calldatacopy(add(base, vkLen), calldatasize(), mul(n, 0x20))
        }
        f.vk = base;
        f.xs = base + vkLen;
        f.pairs = f.xs + n * 0x20;
        f.msm = f.pairs + (count + 3) * 384;
        f.scratch = f.msm + msmLen * 160;
    }

    /// Pair i gets (r_i A_i, B_i); MSM slot i gets (C_i, r_i).
    function _member(Frame memory f, uint256 pr, uint256 i, uint256 w) internal view returns (bool ok) {
        uint256 pair = f.pairs + i * 384;
        uint256 slot = f.msm + i * 160;
        uint256 scratch = f.scratch;
        assembly ("memory-safe") {
            ok := 1
            switch i
            case 0 { calldatacopy(pair, pr, 128) }
            default {
                calldatacopy(scratch, pr, 128)
                mstore(add(scratch, 128), w)
                ok := staticcall(G1_MUL_GAS, 0x0c, scratch, 160, pair, 128)
                ok := and(ok, eq(returndatasize(), 128))
            }
            calldatacopy(add(pair, 128), add(pr, 128), 256)
            calldatacopy(slot, add(pr, 384), 128)
            mstore(add(slot, 128), w)
        }
    }

    /// X_j += r_i x_ij for every j; false if an input is at or above R.
    function _inputs(Frame memory f, uint256 row, uint256 n, uint256 w) internal pure returns (bool ok) {
        uint256 xs = f.xs;
        assembly ("memory-safe") {
            ok := 1
            for { let j := 0 } lt(j, n) { j := add(j, 1) } {
                let x := calldataload(add(row, mul(j, 0x20)))
                if iszero(lt(x, R)) { ok := 0 }
                let acc := add(xs, mul(j, 0x20))
                mstore(acc, addmod(mload(acc), mulmod(w, x, R), R))
            }
        }
    }

    /// G1MSM over `k` slots at `input` into the G1 half of `pair`, then the G2 point at `g2` into its other half.
    function _msmInto(uint256 input, uint256 k, uint256 pair, uint256 g2) internal view returns (bool ok) {
        uint256 gas_ = _g1MsmGas(k);
        assembly ("memory-safe") {
            ok := staticcall(gas_, 0x0c, input, mul(k, 160), pair, 128)
            ok := and(ok, eq(returndatasize(), 128))
            mcopy(add(pair, 128), g2, 256)
        }
    }

    /// Weights every member into the frame; returns s = sum_i r_i, or ok = false.
    function _members(Frame memory f, bytes calldata proofs, bytes32[] calldata publicInputs, uint256 count, uint256 rho)
        internal
        view
        returns (bool ok, uint256 s)
    {
        uint256 n = nPublic;
        uint256 po;
        uint256 xo;
        assembly ("memory-safe") {
            po := proofs.offset
            xo := publicInputs.offset
        }
        ok = true;
        uint256 w = 1;
        for (uint256 i = 0; ok && i < count; ++i) {
            ok = _member(f, po + i * PROOF_BYTES, i, w) && _inputs(f, xo + i * n * 0x20, n, w);
            s = addmod(s, w, R);
            w = mulmod(w, rho, R);
        }
    }

    /// MSM input s IC_0 + sum_j X_j IC_j, written over the MSM slots.
    function _fillIc(Frame memory f, uint256 n, uint256 s) internal pure {
        uint256 ic = f.vk + VK_FIXED_BYTES;
        uint256 msm = f.msm;
        uint256 xs = f.xs;
        assembly ("memory-safe") {
            mcopy(msm, ic, 128)
            mstore(add(msm, 128), s)
            for { let j := 0 } lt(j, n) { j := add(j, 1) } {
                let slot := add(msm, mul(add(j, 1), 160))
                mcopy(slot, add(ic, mul(add(j, 1), 128)), 128)
                mstore(add(slot, 128), mload(add(xs, mul(j, 0x20))))
            }
        }
    }

    function _check(bytes calldata proofs, bytes32[] calldata publicInputs, uint256 count, uint256 rho)
        internal
        view
        returns (bool ok)
    {
        uint256 n = nPublic;
        Frame memory f = _frame(count, n);
        uint256 s;
        (ok, s) = _members(f, proofs, publicInputs, count, rho);
        if (!ok) return false;
        // sum_i r_i C_i with -delta
        if (!_msmInto(f.msm, count, f.pairs + (count + 2) * 384, f.vk + 640)) return false;
        // s IC_0 + sum_j X_j IC_j with -gamma
        _fillIc(f, n, s);
        if (!_msmInto(f.msm, n + 1, f.pairs + (count + 1) * 384, f.vk + 384)) return false;
        // s alpha with -beta
        uint256 scratch = f.scratch;
        uint256 vk = f.vk;
        assembly ("memory-safe") {
            mcopy(scratch, vk, 128)
            mstore(add(scratch, 128), s)
        }
        if (!_msmInto(scratch, 1, f.pairs + count * 384, vk + 128)) return false;
        uint256 pairs = f.pairs;
        uint256 pairGas = 32600 * (count + 3) + 37700;
        assembly ("memory-safe") {
            ok := staticcall(pairGas, 0x0f, pairs, mul(add(count, 3), 384), 0x00, 0x20)
            ok := and(and(ok, eq(returndatasize(), 0x20)), eq(mload(0x00), 1))
        }
    }
}
