#!/usr/bin/env python3
"""Show that the forge suite can fail: plant one bug at a time in the batch verifier (and one edit in the committed
gas results), expect the named tests to go red, restore the file byte-identical (sha256 checked) and expect the whole
suite green at the end.

Usage: plants.py [log dir]      (run from the repository root; needs forge)
"""
import hashlib, os, re, subprocess, sys

SRC = "sol/src/Groth16BatchVerifier.sol"
LOGS = sys.argv[1] if len(sys.argv) > 1 else "runs/plants"
os.makedirs(LOGS, exist_ok=True)

# name, text to replace, replacement, tests that must fail (regex for --mt)[, file to plant in]
PLANTS = [
    ("transcript-drops-inputs", "keccak256(member, add(PROOF_BYTES, inBytes))", "keccak256(member, PROOF_BYTES)",
     "test_inputBlindChallengeIsForgeable|testFuzz_challengeBindsEveryByte|testFuzz_inputBlindForgeryAnyCoordinate"),
    ("transcript-drops-key", "mstore(add(t, 0x20), key)", "mstore(add(t, 0x20), 0)", "test_challengeBindsKey"),
    ("transcript-drops-proofs",
     "calldatacopy(member, add(proofs.offset, mul(i, PROOF_BYTES)), PROOF_BYTES)", "",
     "testFuzz_challengeBindsEveryByte"),
    ("no-input-range-check", "if iszero(lt(x, R)) { ok := 0 }", "", "test_rejectsInputAtOrAboveR"),
    ("constant-weights", "w = mulmod(w, rho, R);", "w = mulmod(w, 1, R);", "test_rejectsSwappedInputs"),
    ("unweighted-a", "switch i\n            case 0 { calldatacopy(pair, pr, 128) }",
     "switch 0\n            case 0 { calldatacopy(pair, pr, 128) }", "test_acceptsEveryPrefixUpTo64"),
    ("pairing-output-ignored", "ok := and(and(ok, eq(returndatasize(), 0x20)), eq(mload(0x00), 1))",
     "ok := and(ok, eq(returndatasize(), 0x20))",
     "test_rejectsTamperedMemberAtEachPosition|testFuzz_agreesWithSingleVerifier"),
    ("no-input-count-check", "if (count > MAX_BATCH || publicInputs.length != count * nPublic) return 0;",
     "if (count > MAX_BATCH) return 0;", "test_rejectsShape"),
    ("transcript-drops-count", "mstore(add(t, 0x40), count)", "mstore(add(t, 0x40), 0)", "test_challengeMatchesSpec"),
    ("transcript-drops-domain", "mstore(t, domain)", "mstore(t, 0)", "test_challengeMatchesSpec"),
    ("no-zero-challenge-guard", "if (rho == 0) return false;", "", "test_zeroChallengeIsRefused"),
    ("g1mul-failure-ignored",
     "ok := staticcall(G1_MUL_GAS, 0x0c, scratch, 160, pair, 128)\n                ok := and(ok, eq(returndatasize(), 128))",
     "pop(staticcall(G1_MUL_GAS, 0x0c, scratch, 160, pair, 128))",
     "test_failedMsmCallRejects|test_malformedPrecompileAnswerRejects"),
    ("msm-failure-ignored",
     "ok := staticcall(gas_, 0x0c, input, mul(k, 160), pair, 128)\n            ok := and(ok, eq(returndatasize(), 128))",
     "pop(staticcall(gas_, 0x0c, input, mul(k, 160), pair, 128))\n            ok := 1",
     "test_failedMsmCallRejects|test_malformedPrecompileAnswerRejects"),
    ("msm-return-size-ignored",
     "ok := and(ok, eq(returndatasize(), 128))\n            mcopy(add(pair, 128), g2, 256)",
     "mcopy(add(pair, 128), g2, 256)", "test_malformedPrecompileAnswerRejects"),
    ("pairing-return-size-ignored", "ok := and(and(ok, eq(returndatasize(), 0x20)), eq(mload(0x00), 1))",
     "ok := and(ok, eq(mload(0x00), 1))", "test_malformedPrecompileAnswerRejects"),
    ("committed-gas-edited", '{"n": 16, "gas": 1234425,', '{"n": 16, "gas": 1234426,', "test_gasCurve",
     "results/forge-gas.json"),
]


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def forge(args, log):
    with open(log, "w") as f:
        r = subprocess.run(["forge", "test", *args], cwd="sol", stdout=f, stderr=subprocess.STDOUT,
                           env={**os.environ, "SKIP_DOTENV": "1"})
    return r.returncode, open(log).read()


bad = 0
digests = {}
try:
    for name, old, new, must_fail, *where in PLANTS:
        path = where[0] if where else SRC
        original = open(path).read()
        digests.setdefault(path, (original, sha(path)))
        if original.count(old) != 1:
            sys.exit(f"plant {name}: anchor found {original.count(old)} times in {path}")
        open(path, "w").write(original.replace(old, new))
        rc, out = forge(["--mt", must_fail], os.path.join(LOGS, f"plant-{name}.log"))
        failed = set(re.findall(r"^\[FAIL.*\] (\w+)\(", out, re.M))
        wanted = set(must_fail.split("|"))
        ok = rc != 0 and wanted <= failed
        bad += not ok
        print(f"{'red ' if ok else 'MISS'} {name}: failed {sorted(failed)} (wanted {sorted(wanted)})", flush=True)
        open(path, "w").write(original)
        if sha(path) != digests[path][1]:
            sys.exit(f"restore mismatch in {path}")
finally:
    for path, (original, _) in digests.items():
        open(path, "w").write(original)
for path, (_, digest) in digests.items():
    print(f"restored {path} sha256 {sha(path)} (byte-identical: {sha(path) == digest})")
rc, out = forge([], os.path.join(LOGS, "green.log"))
summary = re.findall(r"Ran \d+ test suites.*", out)
print(f"{'green' if rc == 0 else 'RED'}: {summary[-1] if summary else out[-300:]}")
print(f"{len(PLANTS) - bad} of {len(PLANTS)} plants caught")
sys.exit(1 if bad or rc else 0)
