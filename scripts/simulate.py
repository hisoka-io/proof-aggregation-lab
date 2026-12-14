#!/usr/bin/env python3
"""Transaction gas of the batch verifier (N = 1..64) and of the single verifier under the rules of a live network,
with read-only eth_simulateV1: the runtime code from results/runtime.json is placed by state override, nothing is
deployed or signed. Every call is simulated against one pinned block.

Usage: simulate.py --rpc <url> --out <dir>        live: writes <dir>/head.json, <dir>/<call>.json, <dir>/summary.json
       simulate.py --check <dir>                  offline: rebuild every request from the fixtures and runtime.json,
                                                  check its sha256 against the saved one, rebuild summary.json
       simulate.py --rebuild <dir>                offline: rewrite summary.json from the saved responses
Each <call>.json holds the request's sha256 (the request itself is rebuilt from the repository, not stored) and the
raw response. The gas split uses EIP-2780 (base 15,000 for a call to a contract without value) and EIP-7976 (floor
64 gas per calldata byte) when the block is under Glamsterdam rules, else the 21,000 base and the EIP-7623 floor
(10 gas per token) that Prague introduced and Osaka keeps.
"""
import argparse, hashlib, json, os, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
SENDER = "0x00000000000000000000000000000000000c0de0"
SEL_BATCH = "9e3f2a2c"   # verifyBatch(bytes,bytes32[])
SEL_SINGLE = "ea50d0e4"  # verify(bytes,bytes32[])
# Glamsterdam activation per network (unix seconds), read from each network's published fork schedule.
GLAMSTERDAM = {11155111: 1791294816, 560048: 1797361944}
BASE_2780 = 15_000        # TX_BASE_COST 12,000 + COLD_ACCOUNT_ACCESS 3,000 (call, no value)
FLOOR_7976 = 64           # gas per calldata byte, zero or not
LEGACY_BASE, FLOOR_7623 = 21_000, 10


def word(n):
    return n.to_bytes(32, "big")


def encode(sel, proofs: bytes, inputs: list) -> bytes:
    """ABI encoding of f(bytes, bytes32[])."""
    pad = (-len(proofs)) % 32
    head = word(0x40) + word(0x40 + 32 + len(proofs) + pad)
    return bytes.fromhex(sel) + head + word(len(proofs)) + proofs + b"\0" * pad + word(len(inputs)) + b"".join(inputs)


def load():
    fx = json.load(open(os.path.join(ROOT, "fixtures", "withdraw", "batch.json")))
    rt = json.load(open(os.path.join(ROOT, "results", "runtime.json")))
    proofs = bytes.fromhex(fx["proofs"][2:])
    inputs = [bytes.fromhex(x[2:]) for x in fx["inputs"]]
    return fx["nPublic"], fx["count"], proofs, inputs, rt


def calls():
    """(name, calldata hex, override addresses) for every simulated call."""
    n, count, proofs, inputs, rt = load()
    out = []
    for k in range(1, count + 1):
        cd = encode(SEL_BATCH, proofs[: 512 * k], inputs[: n * k])
        out.append((f"batch-{k:02d}", "0x" + cd.hex(), rt["batchVerifier"]["address"], ("batchVerifier", "vkData")))
    for i in range(count):
        cd = encode(SEL_SINGLE, proofs[512 * i: 512 * (i + 1)], inputs[n * i: n * (i + 1)])
        out.append((f"single-{i:02d}", "0x" + cd.hex(), rt["singleVerifier"]["address"], ("singleVerifier",)))
    return rt, out


def request(rt, cd, to, keys, block):
    overrides = {rt[k]["address"]: {"code": rt[k]["code"]} for k in keys}
    return {"jsonrpc": "2.0", "id": 1, "method": "eth_simulateV1", "params": [{
        "blockStateCalls": [{"stateOverrides": overrides,
                             "calls": [{"from": SENDER, "to": to, "input": cd, "gas": hex(30_000_000)}]}],
        "validation": False}, block]}


def body_sha(req):
    return hashlib.sha256(json.dumps(req, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def post(url, req):
    data = json.dumps(req).encode()
    for attempt in range(5):
        try:
            r = urllib.request.Request(url, data=data, headers={"content-type": "application/json",
                                                                 "user-agent": "research-client"})
            with urllib.request.urlopen(r, timeout=120) as f:
                return json.load(f)
        except Exception as e:  # network hiccup or rate limit: back off and retry
            err = e
            time.sleep(2 + 3 * attempt)
    raise SystemExit(f"{req['method']} failed after retries: {err}")


def split(rule, cd_hex, gas_used):
    data = bytes.fromhex(cd_hex[2:])
    zeros = data.count(0)
    tokens = zeros + 4 * (len(data) - zeros)
    if rule == "glamsterdam":
        intrinsic = BASE_2780 + 4 * tokens
        floor = BASE_2780 + FLOOR_7976 * len(data)
    else:
        intrinsic = LEGACY_BASE + 4 * tokens
        floor = LEGACY_BASE + FLOOR_7623 * tokens
    binds = gas_used == floor and floor > intrinsic
    return {"calldataBytes": len(data), "zeroBytes": zeros, "intrinsic": intrinsic, "floor": floor,
            "floorBinds": binds, "execution": None if binds else gas_used - intrinsic}


def summarize(d, rt, cl):
    head = json.load(open(os.path.join(d, "head.json")))["response"]["result"]
    chain = json.load(open(os.path.join(d, "head.json")))["chainId"]
    ts = int(head["timestamp"], 16)
    rule = "glamsterdam" if chain in GLAMSTERDAM and ts >= GLAMSTERDAM[chain] else "osaka"
    rows, fails = [], []
    for name, cd, to, keys in cl:
        saved = json.load(open(os.path.join(d, f"{name}.json")))
        want = body_sha(request(rt, cd, to, keys, head["number"]))
        if saved["requestSha256"] != want:
            fails.append(f"{name}: saved request sha256 differs from the rebuilt request")
        call = saved["response"]["result"][0]["calls"][0]
        ok = call["status"] == "0x1" and int(call.get("returnData") or "0x0", 16) == 1
        used = int(call["gasUsed"], 16)
        row = {"call": name, "accepted": ok, "gasUsed": used, **split(rule, cd, used)}
        if name.startswith("batch-"):
            row["n"] = int(name[6:])
            row["gasPerProof"] = used / row["n"]
        rows.append(row)
        if not ok:
            fails.append(f"{name}: verifier did not return true")
    return {"chainId": chain, "block": int(head["number"], 16), "timestamp": ts, "rule": rule, "tag": "MEASURED",
            "rows": rows}, fails


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpc")
    ap.add_argument("--out")
    ap.add_argument("--check")
    ap.add_argument("--rebuild")
    a = ap.parse_args()
    rt, cl = calls()
    if a.rebuild:
        summary, fails = summarize(a.rebuild, rt, cl)
        json.dump(summary, open(os.path.join(a.rebuild, "summary.json"), "w"), indent=1)
        print(f"rebuilt {a.rebuild}/summary.json: {len(fails)} failures")
        return 1 if fails else 0
    if a.check:
        summary, fails = summarize(a.check, rt, cl)
        stored = json.load(open(os.path.join(a.check, "summary.json")))
        if stored != summary:
            fails.append("summary.json differs from the one rebuilt from the raw responses")
        print(f"simulate --check {a.check}: {len(summary['rows'])} calls rebuilt, {len(fails)} failures")
        for f in fails:
            print("  FAIL " + f)
        return 1 if fails else 0
    if not (a.rpc and a.out):
        ap.error("--rpc and --out are required without --check")
    os.makedirs(a.out, exist_ok=True)
    chain = int(post(a.rpc, {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})["result"], 16)
    head_req = {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": ["latest", False]}
    head = post(a.rpc, head_req)
    json.dump({"chainId": chain, "request": head_req, "response": head}, open(os.path.join(a.out, "head.json"), "w"), indent=1)
    block = head["result"]["number"]
    for name, cd, to, keys in cl:
        req = request(rt, cd, to, keys, block)
        resp = post(a.rpc, req)
        if "error" in resp:
            raise SystemExit(f"{name}: {resp['error']}")
        json.dump({"requestSha256": body_sha(req), "response": resp}, open(os.path.join(a.out, f"{name}.json"), "w"), indent=1)
        print(f"{name}: gasUsed {int(resp['result'][0]['calls'][0]['gasUsed'], 16):,}", flush=True)
    summary, fails = summarize(a.out, rt, cl)
    json.dump(summary, open(os.path.join(a.out, "summary.json"), "w"), indent=1)
    print(f"chain {chain} block {summary['block']} rule {summary['rule']}: {len(fails)} failures")
    for f in fails:
        print("  FAIL " + f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
