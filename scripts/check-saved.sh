#!/usr/bin/env bash
# Offline checks of the saved eth_simulateV1 runs, then three planted errors that must turn them red.
#   scripts/check-saved.sh        (from the repository root; python3 only, no network)
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
for d in results/sim/*/; do
  python3 -B scripts/simulate.py --check "$d" || fail=1
done
python3 -B scripts/table.py --check | tail -n 1 || fail=1
[ "$fail" = 0 ] && echo "green: every saved run rebuilds from its raw responses" || echo "RED: saved runs do not rebuild"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=$(ls -d results/sim/sepolia-*/ | head -n 1)
plant() {  # $1 = label, $2 = python edit applied to the copy
  rm -rf "$work/run" && cp -r "$src" "$work/run"
  python3 -B -c "$2" "$work/run"
  if python3 -B scripts/simulate.py --check "$work/run" > "$work/out.txt" 2>&1; then
    echo "MISS plant $1: --check stayed green"; fail=1
  else
    echo "red  plant $1: $(grep -m1 FAIL "$work/out.txt" | sed 's/^ *//')"
  fi
}
plant "gasUsed edited in a raw response" '
import json,sys; p=sys.argv[1]+"/batch-07.json"; d=json.load(open(p))
c=d["response"]["result"][0]["calls"][0]; c["gasUsed"]=hex(int(c["gasUsed"],16)-1000); json.dump(d,open(p,"w"))'
plant "request digest of another call" '
import json,sys; a=json.load(open(sys.argv[1]+"/batch-03.json")); p=sys.argv[1]+"/batch-04.json"; d=json.load(open(p))
d["requestSha256"]=a["requestSha256"]; json.dump(d,open(p,"w"))'
plant "verifier returned false" '
import json,sys; p=sys.argv[1]+"/single-05.json"; d=json.load(open(p))
d["response"]["result"][0]["calls"][0]["returnData"]="0x"+"00"*32; json.dump(d,open(p,"w"))'
exit $fail
