#!/usr/bin/env python3
"""Make N Groth16/BLS12-381 proofs of the ported Howl withdraw statement under one test key, with nbls.

Usage: gen_fixtures.py <nbls binary> <noir-groth16-bls12-381 checkout> <N> <work dir> <fixture out dir>

For proof i the witness comes from the checkout's scripts/howl_witness.py with seed 20261213 + i (distinct keys,
Merkle paths, nullifiers and public inputs; seed 20261213 is the checkout's committed witness). Each witness is built
into <work>/w<i> with `nbls build`; every r1cs.json must hash the same, so one `nbls setup` (a TEST KEY from OS
randomness) serves all of them. Each proof is made with `nbls prove` and checked with `nbls verify`.
Writes <fixture out>/vk.json (nbls format) and <fixture out>/proofs.json (list of {seed, proof, public_inputs}).
The checkout's circuits/howl/{wbuild,withdraw,deposit}/Prover.toml are rewritten; use a scratch clone.
"""
import hashlib, json, os, shutil, subprocess, sys

nbls, checkout, n, work, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
port = os.path.join(checkout, "circuits", "howl")
os.makedirs(work, exist_ok=True)
os.makedirs(out, exist_ok=True)


def run(*args):
    r = subprocess.run(list(args), capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"failed ({r.returncode}): {' '.join(args)}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


dirs, r1cs_hash = [], None
for i in range(n):
    seed = 20261213 + i
    run(sys.executable, os.path.join(checkout, "scripts", "howl_witness.py"), nbls, port, str(seed))
    d = os.path.join(work, f"w{i}")
    run(nbls, "build", os.path.join(port, "withdraw"), d)
    h = sha(os.path.join(d, "r1cs.json"))
    if r1cs_hash is None:
        r1cs_hash = h
    elif h != r1cs_hash:
        sys.exit(f"r1cs.json of seed {seed} differs ({h} != {r1cs_hash}); one key cannot serve both")
    dirs.append((seed, d))
    print(f"built seed {seed}", flush=True)

key = dirs[0][1]
print(run(nbls, "setup", key).strip())
proofs = []
for seed, d in dirs:
    if d != key:
        for f in ("pk.bin", "vk.bin", "vk.json"):
            shutil.copy(os.path.join(key, f), os.path.join(d, f))
    run(nbls, "prove", d)
    run(nbls, "verify", d)
    pj = json.load(open(os.path.join(d, "proof.json")))
    proofs.append({"seed": seed, "proof": pj["proof"], "public_inputs": pj["public_inputs"]})
    print(f"proved and verified seed {seed}", flush=True)

shutil.copy(os.path.join(key, "vk.json"), os.path.join(out, "vk.json"))
with open(os.path.join(out, "proofs.json"), "w") as f:
    json.dump({"format": "proof-aggregation-lab-proofs-v1", "statement": "howl withdraw (ported, BLS12-381)",
               "r1cs_sha256": r1cs_hash, "proofs": proofs}, f, indent=1)
distinct = len({tuple(p["public_inputs"]) for p in proofs})
print(f"wrote {len(proofs)} proofs ({distinct} distinct public-input vectors), r1cs sha256 {r1cs_hash}")
