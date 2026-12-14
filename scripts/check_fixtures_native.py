#!/usr/bin/env python3
"""Check the committed withdraw fixtures with nbls, without the proving key.

Usage: check_fixtures_native.py <nbls binary> <noir-groth16-bls12-381 checkout> <work dir> [fixture dir]

1. Native verification: every proof in <fixture dir>/proofs.json verifies with `nbls verify` under the committed
   <fixture dir>/vk.bin, and one copy with a changed public input is refused (the check can fail).
2. Witness rebuild: for every member, the checkout's scripts/howl_witness.py with the member's seed, then
   `nbls build`; the R1CS must hash to the recorded r1cs_sha256 and the witness's public part (values 1 to 18) must
   equal the member's public inputs.
The checkout's circuits/howl/{wbuild,withdraw,deposit}/Prover.toml are rewritten; use a scratch clone.
"""
import hashlib, json, os, shutil, subprocess, sys

nbls, checkout, work = sys.argv[1], sys.argv[2], sys.argv[3]
fixture = sys.argv[4] if len(sys.argv) > 4 else "fixtures/withdraw"
port = os.path.join(checkout, "circuits", "howl")
data = json.load(open(os.path.join(fixture, "proofs.json")))
members = data["proofs"]
vdir, bdir = os.path.join(work, "verify"), os.path.join(work, "build")
os.makedirs(vdir, exist_ok=True)
shutil.copy(os.path.join(fixture, "vk.bin"), os.path.join(vdir, "vk.bin"))


def run(*args):
    return subprocess.run(list(args), capture_output=True, text=True)


def proof_bin(proof):
    """512-byte EIP-2537 calldata A || B || C to arkworks' uncompressed BLS12-381 encoding (zcash format): each Fp
    as 48 big-endian bytes, G2 coordinates as c1 || c0."""
    fp = [bytes.fromhex(proof)[64 * i + 16:64 * (i + 1)] for i in range(8)]
    return b"".join(fp[i] for i in (0, 1, 3, 2, 5, 4, 6, 7))


def proof_file(name, proof, inputs):
    """nbls verify reads proof.bin and checks it against the calldata in proof.json, so a wrong conversion dies."""
    open(os.path.join(vdir, "proof.bin"), "wb").write(proof_bin(proof))
    path = os.path.join(vdir, name)
    json.dump({"curve": "BLS12-381", "format": "nbls-groth16-proof-v1", "proof": proof, "public_inputs": inputs},
              open(path, "w"))
    return path


accepted = 0
for k, m in enumerate(members):
    r = run(nbls, "verify", vdir, proof_file(f"proof-{k}.json", m["proof"], m["public_inputs"]))
    accepted += r.returncode == 0
    if r.returncode != 0:
        print(f"member {k} (seed {m['seed']}) refused: {r.stdout.strip()} {r.stderr.strip()}", flush=True)
print(f"native verify: {accepted} of {len(members)} accepted", flush=True)
bad_inputs = list(members[0]["public_inputs"])
bad_inputs[7] = format(int(bad_inputs[7], 16) + 1, "064x")
refused = run(nbls, "verify", vdir, proof_file("proof-tampered.json", members[0]["proof"], bad_inputs)).returncode != 0
print(f"native verify of member 0 with public input 7 + 1: {'refused' if refused else 'ACCEPTED'}", flush=True)

matched = 0
for k, m in enumerate(members):
    w = run(sys.executable, os.path.join(checkout, "scripts", "howl_witness.py"), nbls, port, str(m["seed"]))
    b = run(nbls, "build", os.path.join(port, "withdraw"), bdir) if w.returncode == 0 else w
    if b.returncode != 0:
        print(f"seed {m['seed']}: build failed: {b.stdout[-300:]} {b.stderr[-300:]}", flush=True)
        continue
    r1cs = hashlib.sha256(open(os.path.join(bdir, "r1cs.json"), "rb").read()).hexdigest()
    pub = json.load(open(os.path.join(bdir, "witness.json")))["values"][1:1 + len(m["public_inputs"])]
    ok = r1cs == data["r1cs_sha256"] and pub == m["public_inputs"]
    matched += ok
    print(f"seed {m['seed']}: r1cs {'same' if r1cs == data['r1cs_sha256'] else r1cs}, public inputs "
          f"{'equal' if pub == m['public_inputs'] else 'DIFFER'}", flush=True)
print(f"witness rebuild: {matched} of {len(members)} members match (r1cs sha256 {data['r1cs_sha256']})")
sys.exit(0 if accepted == len(members) and refused and matched == len(members) else 1)
