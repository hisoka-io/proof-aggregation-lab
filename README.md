# proof-aggregation-lab

A Solidity batch verifier for Groth16 proofs on BLS12-381 that share one verifying key. It checks N proofs with one
EIP-2537 pairing check of N + 3 pairs, using a random linear combination whose weights come from a Fiat-Shamir
challenge over the full statement: the verifying key's hash, N, every proof and every public input. On 64 proofs of
the ported Howl withdraw statement (18 public inputs each), a batch of 64 costs 75,925 gas per proof as a whole
transaction under Glamsterdam rules, 21.7% of verifying each proof in its own transaction (349,420 gas). The repository
also shows, on its own code only, why the public inputs must be in the challenge: a variant that leaves them out
accepts a batch of false statements.

**Status: experimental.** Scope: one statement, one verifying key, N = 1 to 64, gas from forge and from read-only
`eth_simulateV1` calls (nothing deployed). Every key here is a test key from a single-party development setup. The
batch verifier is an optional aggregator path off the user's path: a user's proof goes through no recursion, and every
user can always submit a proof directly to the single verifier. A second aggregation scheme, a record-many registry
and a written trust and liveness design are the next milestones ([RESULTS.md](RESULTS.md) section 5). To reproduce,
see [Run it](#run-it) (`cd sol && forge test`).

## Headline numbers (details, tags and the full N = 1 to 64 table in [RESULTS.md](RESULTS.md))

Whole-transaction gasUsed from read-only `eth_simulateV1` on Sepolia (Glamsterdam rules, block 12,333,143) with the
verifier placed by state override; execution from forge. All MEASURED; "vs single" is DERIVED (per-proof batch gas
over the mean single-proof transaction, 349,420).

| N | verifyBatch execution (forge) | Transaction gasUsed (Glamsterdam) | Per proof | vs single |
|---:|---:|---:|---:|---:|
| 1 | 361,662 | 393,986 | 393,986 | 112.8% |
| 2 | 422,752 | 468,776 | 234,388 | 67.1% |
| 4 | 538,863 | 612,275 | 153,069 | 43.8% |
| 8 | 771,764 | 899,892 | 112,486 | 32.2% |
| 16 | 1,234,425 | 1,472,045 | 92,003 | 26.3% |
| 32 | 2,150,740 | 2,607,476 | 81,484 | 23.3% |
| 64 | 3,964,579 | 4,859,223 | 75,925 | 21.7% |

- Single verification of the same proofs: 320,097 execution (forge) and 349,385 to 349,457 per transaction
  (Glamsterdam, 64 of 64 proofs; MEASURED).
- The EIP-7976 calldata floor (64 gas per byte) binds for 0 of 128 simulated calls (MEASURED); each extra proof adds
  about 70,400 gas to the transaction (N = 32 to 64, DERIVED from the table), of which 50,900 is EIP-2537 precompile
  work (DERIVED from EIP-2537 prices).
- Tests: 24 forge tests (4 of them fuzzed, 256 runs each) pass, among them a differential check against the single
  verifier and one test per fail-closed path (failed or malformed precompile answers, off-subgroup points, a zero
  challenge); 16 of 16 plants turn named tests red and every restored file is byte-identical (MEASURED).
- Negative test: with weights fixed before the public inputs, moving member 0's withdraw value to 10^24 and member
  1's matching input by the compensating amount gives two false statements that the input-blind variant accepts as a
  batch; the same attack on the full-statement verifier is rejected. A fuzz test repeats it for any input, any target
  value and any pair of members.

## Run it

```sh
(cd sol && forge test)                 # 24 tests: correctness, fail-closed paths, forgery, the N = 1..64 gas curve
python3 -B scripts/plants.py           # 16 plants, each red, then restored byte-identical and green
bash scripts/check-saved.sh            # offline: rebuild the saved eth_simulateV1 runs and the gas table
```

Needs Foundry's `forge` (tested with 1.3.2; solc 0.8.30 is fetched by forge) and Python 3.10 or newer (standard
library only). No library checkout is needed. [REPRODUCE.md](REPRODUCE.md) covers the live re-run against a public
RPC and how the fixtures were made.

## How it works

For proofs (A_i, B_i, C_i) with public inputs x_i, the verifier checks

```
prod_i e(r_i A_i, B_i) * e(s alpha, -beta) * e(sum_i r_i vk_x_i, -gamma) * e(sum_i r_i C_i, -delta) == 1
```

with r_i = rho^i (r_0 = 1), s = sum_i r_i, and rho = keccak256(domain || vkHash || N || h_0 || ... || h_{N-1}) mod r,
where h_i = keccak256(proof_i || inputs_i). The public-input term collapses to one MSM over the key's 19 IC points for
the whole batch: sum_i r_i vk_x_i = s IC_0 + sum_j (sum_i r_i x_ij) IC_j. Per proof the cost is one pairing (32,600
gas), one G1 multiplication (12,000) and a share of one G1 MSM. The verifying key is stored once as contract code and
read with EXTCODECOPY. Inputs at or above the scalar order, wrong lengths, malformed or off-subgroup points and an
empty or oversized batch (above 128) all return false. Source: [sol/src/Groth16BatchVerifier.sol](sol/src/Groth16BatchVerifier.sol).

## Builds on

Groth16 (Jens Groth, ePrint 2016/260); small-exponent batch verification (Bellare, Garay and Rabin, EUROCRYPT 1998);
EIP-2537, EIP-2780 and EIP-7976 (ethereum/EIPs, CC0); the `nbls` Noir-to-Groth16 toolchain and its BLS12-381 port of
Howl's withdraw circuit ([noir-groth16-bls12-381](https://github.com/hisoka-io/noir-groth16-bls12-381/tree/acee1e77ba37ffa7e26e27d06a882894ace4e2a6) at `acee1e7`, MIT OR Apache-2.0), which made
the proofs and generated the single verifier used as the baseline; Howl's circuits ([hisoka-io/darkpool](https://github.com/hisoka-io/darkpool/tree/b17ae056530b723506a46d52517793712488f491) at `b17ae056`, Apache-2.0); arkworks (through nbls);
Foundry. Full list with licences in [SOURCES.md](SOURCES.md) and [NOTICE](NOTICE).

## Licence

MIT OR Apache-2.0 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). See [NOTICE](NOTICE).
