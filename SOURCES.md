# Sources

Read on 2026-12-14 unless stated. "Used" means code or data from it is in this repository (see NOTICE); "learned"
means an idea or method; "read" means only read; "found" means a reference for a later milestone of this lab.

| Source | Link | Licence | Use |
|---|---|---|---|
| EIP-2537, BLS12-381 precompiles | https://eips.ethereum.org/EIPS/eip-2537 (raw text from ethereum/EIPs master, sha256 7071929b494198ebe39125c190f3442edb3c55192135b62ed2795072b87e9e53) | CC0-1.0 | Used: precompile addresses, encodings, G1MSM discount table (checked equal to nbls's copy, 128 of 128), pairing price; subgroup checks in MSM and pairing |
| EIP-2780, reduce intrinsic transaction gas | https://eips.ethereum.org/EIPS/eip-2780 (sha256 1c6b65ea16676301a01f277aa28875f34677cd65e4cc834b26c2802940329a3b) | CC0-1.0 | Used: 15,000 base for a call to a contract without value |
| EIP-8038, state-access gas cost update | https://eips.ethereum.org/EIPS/eip-8038 (ethereum/EIPs master, read 2026-12-14, status Last Call, sha256 efa4bc1f7aba5272022b1278d784e77bfe336282db400164279592015148d864) | CC0-1.0 | Used: COLD_ACCOUNT_ACCESS 2,600 to 3,000 and the extra WARM_ACCESS for EXTCODECOPY, to explain a 500-gas gap |
| EIP-7976, calldata floor 64 gas per byte | https://eips.ethereum.org/EIPS/eip-7976 (sha256 e8ca247a5565f78af284f1211f3e24d37813f892b73058c79c53562914204859) | CC0-1.0 | Used: floor formula |
| EIP-7623, calldata floor (Prague, kept in Osaka) | https://eips.ethereum.org/EIPS/eip-7623 (sha256 b991940be17e3265684047d49b0f5758742c3873b88efaa9aa30e4229ea92c33) | CC0-1.0 | Used: Osaka floor formula (10 gas per token) |
| J. Groth, "On the Size of Pairing-based Non-interactive Arguments" | https://eprint.iacr.org/2016/260 | paper | Learned: the verification equation |
| M. Bellare, J. Garay, T. Rabin, "Fast Batch Verification for Modular Exponentiation and Digital Signatures", EUROCRYPT 1998 | proceedings paper | paper | Learned: the small-exponents batch test behind random-linear-combination batching (background, not re-read here) |
| N. Gailly, M. Maller, A. Nitulescu, "SnarkPack" | https://eprint.iacr.org/2021/529 | paper | Read: logarithmic-size Groth16 aggregation, a candidate second scheme for this lab |
| noir-groth16-bls12-381 (nbls) at acee1e7 | https://github.com/hisoka-io/noir-groth16-bls12-381/tree/acee1e77ba37ffa7e26e27d06a882894ace4e2a6 | MIT OR Apache-2.0 | Used: nbls to make keys, proofs and the baseline single verifier; its witness script and BLS12-381 port of Howl's withdraw; its committed withdraw fixture |
| hisoka-io/darkpool (Howl) at b17ae056 | https://github.com/hisoka-io/darkpool/tree/b17ae056530b723506a46d52517793712488f491 | Apache-2.0 | Used through the port: the withdraw statement being proved |
| eth-verifier-costs at bbcf4ae | https://github.com/hisoka-io/eth-verifier-costs/tree/bbcf4ae47ab5f8ac794617bbb913edb48c31648f | MIT OR Apache-2.0 | Learned: calling a verifier alone in a state override of a read-only eth_simulateV1 call and splitting gasUsed into intrinsic, floor and execution; the code here is written fresh |
| Foundry (forge 1.3.2) | https://github.com/foundry-rs/foundry | MIT OR Apache-2.0 | Tool: tests, gas, `lastCallGas()` |
| Public RPC endpoints | https://ethereum-sepolia-rpc.publicnode.com, https://ethereum-rpc.publicnode.com | service | Read-only eth_chainId, eth_getBlockByNumber, eth_simulateV1 |
| arkworks-rs/ripp, nikkolasg/snarkpack | https://github.com/arkworks-rs/ripp, https://github.com/nikkolasg/snarkpack | Apache-2.0, MIT | Found; candidates for the off-chain SnarkPack comparison, a next milestone |
| EIP-8288 and EIPs PR #12664 (batched generic proof dependencies) | https://eips.ethereum.org/EIPS/eip-8288, https://github.com/ethereum/EIPs/pull/12664 | CC0-1.0 | Found; protocol-level counterpart of the record-many registry milestone |
| matter-labs/era-contracts PR #2745 (verify once, record many) | https://github.com/matter-labs/era-contracts/pull/2745 | MIT | Found; registry pattern for the record-many registry milestone |
| NEBRA UPA, Aligned Layer, zkVerify | https://github.com/NebraZKP/UPA, https://github.com/yetanotherco/aligned_layer, https://github.com/zkVerify/zkVerify | MIT, MIT, Apache-2.0 | Found; aggregation services with their own trust models, comparison points for the written trust and liveness design |
