# Reproduce

Needs: Foundry's `forge` (tested with 1.3.2; solc 0.8.30 is fetched by forge on the initial build) and Python 3.10 or
newer (standard library only). No library checkout, no network for steps 1 to 4. Disk: under 50 MB.

## 1. Tests and the forge gas curve (about 30 s)

```sh
cd sol && forge test
```

24 tests pass. `test_gasCurve` measures the gas curve and requires it, and the deployed runtime code, to equal the
committed `results/forge-gas.json` and `results/runtime.json`; `PAL_WRITE_RESULTS=1 forge test --mt test_gasCurve`
rewrites them instead (then `git diff results/`). Verifier gas is deterministic: it depends on the batch size, not on
the key or proof values (`test_gasDependsOnlyOnN`). Fuzz tests report `runs: 256`; after a red run forge also replays
the failures it saved in `sol/cache/fuzz/`, so counts of 258 or 259 then appear.

## 2. The tests can fail

```sh
python3 -B scripts/plants.py              # from the repository root; logs in runs/plants/
```

Plants 15 bugs in `sol/src/Groth16BatchVerifier.sol` and one edited figure in `results/forge-gas.json`, one at a
time, expects the named tests to fail, restores each file byte-identical (sha256 checked) and runs the whole suite
green. It prints `16 of 16 plants caught`.

## 3. Saved eth_simulateV1 runs and the gas table, offline

```sh
bash scripts/check-saved.sh
```

Rebuilds every saved request from the fixtures and `results/runtime.json`, checks its sha256 against the saved one,
rebuilds each `summary.json` from the raw responses, checks `results/gas-curve.md` and `.csv` against the data, then
plants three errors in a copy of a run (an edited gasUsed, a request digest of another call, a verifier returning
false) and expects each to turn the check red.

## 4. The table

```sh
python3 -B scripts/table.py               # prints results/gas-curve.md from the data
```

## 5. Live re-run (read-only, public RPC)

```sh
python3 -B scripts/simulate.py --rpc https://ethereum-sepolia-rpc.publicnode.com --out results/sim/sepolia-<UTC stamp>
python3 -B scripts/simulate.py --rpc https://ethereum-rpc.publicnode.com --out results/sim/mainnet-<UTC stamp>
python3 -B scripts/table.py --write       # uses the newest run per rule (glamsterdam, osaka) in sort order
```

128 `eth_simulateV1` calls per network (64 batch sizes, 64 single proofs), each against the block that was latest at
the start, with the verifier code placed by state override. Nothing is deployed or signed. Execution gas should match
the saved runs exactly; whole-transaction gas depends only on the calldata, so it matches too unless a network changes
its rules. Glamsterdam rules apply on Sepolia from timestamp 1791294816 (the script reads the block timestamp).

## 6. How the fixtures were made (optional; needs the nbls toolchain)

The proofs come from `nbls` in the [noir-groth16-bls12-381](https://github.com/hisoka-io/noir-groth16-bls12-381) repository at commit
acee1e77ba37ffa7e26e27d06a882894ace4e2a6, which ports Howl's withdraw circuit to BLS12-381. With a clone of it at
`$NG` (use a scratch clone: the witness script rewrites its `Prover.toml` files):

```sh
git clone https://github.com/hisoka-io/noir-groth16-bls12-381 $NG && git -C $NG checkout acee1e77ba37ffa7e26e27d06a882894ace4e2a6
(cd $NG && bash scripts/fetch-noir.sh && cd nbls && cargo build --release)      # Rust 1.89.0, pinned there
NBLS=$NG/nbls/target/release/nbls
python3 -B scripts/gen_fixtures.py $NBLS $NG 64 <work dir> fixtures/withdraw    # about 10 minutes on 16 cores
cp <work dir>/w0/vk.bin fixtures/withdraw/                                     # for the native check below
python3 -B scripts/sol_fixture.py fixtures/withdraw/vk.json fixtures/withdraw/proofs.json fixtures/withdraw/batch.json
$NBLS verifier <work dir>/w0 WithdrawVerifier && cp <work dir>/w0/WithdrawVerifier.sol sol/src/baseline/
```

Each run makes a fresh test key, so the fixture files and the baseline verifier change; the gas figures do not
(execution depends only on N), and the whole-transaction figures move only with the count of zero bytes in the
calldata. `fixtures/nbls-reference-withdraw/` is a copy of that repository's committed withdraw key and proof
(`sol/fixtures/howl_withdraw/`), turned into the test format with `sol_fixture.py`.

To check the committed fixtures natively without the proving key (about 12 minutes on 16 cores; uses a scratch clone at `$NG`):

```sh
python3 -B scripts/check_fixtures_native.py $NBLS $NG <work dir>
```

It verifies all 64 proofs with `nbls verify` under `fixtures/withdraw/vk.bin`, expects one proof with a changed
public input to be refused, and rebuilds each member's witness from its seed, comparing the R1CS sha256 and the public
inputs. It prints `native verify: 64 of 64 accepted` and `witness rebuild: 64 of 64 members match`.
