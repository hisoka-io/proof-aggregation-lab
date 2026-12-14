#!/usr/bin/env python3
"""Gas tables from results/forge-gas.json and the eth_simulateV1 summaries in results/sim/*/summary.json.

Usage: table.py [--write | --check]   prints the markdown table; --write also writes results/gas-curve.md and .csv;
                                      --check exits 1 if those files differ from what the data gives
Columns: forge execution of verifyBatch (MEASURED), the EIP-2537 precompile share of it (DERIVED from the EIP-2537
prices: N + 3 pairings, N - 1 single G1 multiplications for r_i A_i plus one for s alpha, a G1MSM of N points and
one of nPublic + 1 points), and per network the whole-transaction gasUsed (MEASURED) per proof, against N single
verifications of the same proofs (each its own transaction).
"""
import glob, json, os, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DISC = [1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665, 661, 658,
        654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606,
        604, 603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576]


def msm(k):
    return k * 12000 * DISC[k - 1] // 1000


def precompiles(n, npub=18):
    return 32600 * (n + 3) + 37700 + 12000 * n + msm(n) + msm(npub + 1)


def main():
    forge = json.load(open(os.path.join(ROOT, "results", "forge-gas.json")))
    fg = {r["n"]: r for r in forge["batch"]}
    single_exec = forge["single"][0]
    sims = {}
    for p in sorted(glob.glob(os.path.join(ROOT, "results", "sim", "*", "summary.json"))):
        s = json.load(open(p))
        sims[s["rule"]] = (s, os.path.basename(os.path.dirname(p)))
    order = [r for r in ("glamsterdam", "osaka") if r in sims]
    single_tx = {}
    for rule in order:
        rows = [r for r in sims[rule][0]["rows"] if r["call"].startswith("single-")]
        single_tx[rule] = sum(r["gasUsed"] for r in rows) / len(rows)
    head = ["N", "forge verifyBatch", "per proof", "precompiles (DERIVED)", "other execution"]
    for rule in order:
        head += [f"{rule} tx gasUsed", "per proof", "vs single", "floor binds"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---:|" * len(head)]
    csv = [",".join(h.replace(" ", "_") for h in head)]
    for n in sorted(fg):
        g = fg[n]["gas"]
        pc = precompiles(n)
        cells = [n, f"{g:,}", f"{g / n:,.0f}", f"{pc:,}", f"{g - pc:,}"]
        raw = [n, g, round(g / n), pc, g - pc]
        for rule in order:
            r = next(x for x in sims[rule][0]["rows"] if x.get("n") == n)
            per = r["gasUsed"] / n
            cells += [f"{r['gasUsed']:,}", f"{per:,.0f}", f"{per / single_tx[rule]:.1%}", "yes" if r["floorBinds"] else "no"]
            raw += [r["gasUsed"], round(per), round(per / single_tx[rule], 4), int(r["floorBinds"])]
        lines.append("| " + " | ".join(str(c) for c in cells) + " |")
        csv.append(",".join(str(c) for c in raw))
    notes = [f"Single verification of one proof: forge execution {single_exec:,} (all 64 proofs equal: "
             f"{min(forge['single']) == max(forge['single'])})."]
    for rule in order:
        s, d = sims[rule]
        rows = [r for r in s["rows"] if r["call"].startswith("single-")]
        notes.append(f"{rule}: chain {s['chainId']} block {s['block']} ({d}); single-proof transaction gasUsed "
                     f"{min(r['gasUsed'] for r in rows):,} to {max(r['gasUsed'] for r in rows):,}, mean "
                     f"{single_tx[rule]:,.0f}; floor binds for {sum(r['floorBinds'] for r in s['rows'])} of "
                     f"{len(s['rows'])} calls.")
    md = "\n".join(lines) + "\n\n" + "\n".join("- " + x for x in notes) + "\n"
    print(md)
    if "--check" in sys.argv:
        same = (open(os.path.join(ROOT, "results", "gas-curve.md")).read() == md and
                open(os.path.join(ROOT, "results", "gas-curve.csv")).read() == "\n".join(csv) + "\n")
        print("table --check: " + ("results/gas-curve.md and .csv match the data" if same else "MISMATCH"))
        sys.exit(0 if same else 1)
    if "--write" in sys.argv:
        open(os.path.join(ROOT, "results", "gas-curve.md"), "w").write(md)
        open(os.path.join(ROOT, "results", "gas-curve.csv"), "w").write("\n".join(csv) + "\n")


if __name__ == "__main__":
    main()
