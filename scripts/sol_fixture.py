#!/usr/bin/env python3
"""Turn an nbls vk.json (and optionally proofs.json or an nbls proof.json) into the flat JSON the forge tests read.

Usage: sol_fixture.py <vk.json> <proofs.json | nbls proof.json> <out.json>
Output: {"vk": "0x" alpha || -beta || -gamma || -delta || IC_0..IC_n, "nPublic": n, "count": N,
         "proofs": "0x" proof_0 || ... || proof_{N-1}, "inputs": [N * n bytes32, member by member]}
"""
import json, sys

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
vk = json.load(open(sys.argv[1]))
src = json.load(open(sys.argv[2]))
members = src["proofs"] if "proofs" in src else [src]
n = vk["n_public"]
assert len(vk["ic"]) == n + 1
key = vk["alpha_g1"] + vk["neg_beta_g2"] + vk["neg_gamma_g2"] + vk["neg_delta_g2"] + "".join(vk["ic"])
assert len(key) == 2 * (896 + 128 * (n + 1))
proofs, inputs = "", []
for m in members:
    assert len(m["proof"]) == 1024 and len(m["public_inputs"]) == n
    proofs += m["proof"]
    for x in m["public_inputs"]:
        assert int(x, 16) < R
        inputs.append("0x" + x.rjust(64, "0"))
out = {"vk": "0x" + key, "nPublic": n, "count": len(members), "proofs": "0x" + proofs, "inputs": inputs}
with open(sys.argv[3], "w") as f:
    json.dump(out, f, indent=0)
print(f"{sys.argv[3]}: {len(members)} members, {n} public inputs each, key {len(key) // 2} bytes")
