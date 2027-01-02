#!/bin/bash
# SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
# SPDX-License-Identifier: MIT
# The tests of binaric.json, four native ones that need a key or more fuel than `project test` gives, and the
# verifier's own tests and its vectors of the message forms, all at the same time. Run build.sh first.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
python3 - "$W" <<'PY'
import json, os, sys
m = json.load(open("binaric.json"))
for i in range(4):
    json.dump({**m, "store": os.path.abspath(".binaric"), "targets": {}, "tests": m["tests"][i::4]}, open(f"{sys.argv[1]}/{i}.json", "w"))
PY
manifest() {
  binaric project test "$W/$1.json" --fuel unlimited --jobs 2 > "$W/$1.res" 2>&1 || { grep -B3 -A4 '"FAIL"' "$W/$1.res" || tail -n 5 "$W/$1.res"; return 1; }; }
native() {
  binaric compile "test/$1.sexpr" --store .binaric -o "$W/$1" > "$W/$1.log" 2>&1 || { cat "$W/$1.log"; return 1; }
  if "$W/$1" > /dev/null; then echo "PASS $1 (native)"; else echo "FAIL $1 (native)"; return 1; fi; }
pids=()
for i in 0 1 2 3; do manifest "$i" & pids+=($!); done
for t in t_head_sign t_takedown_sign t_chunks t_form_limits; do native "$t" & pids+=($!); done
cargo test --quiet --offline --manifest-path tests/verifier/Cargo.toml & pids+=($!)
./tests/forms.sh & pids+=($!)
bad=0
for p in "${pids[@]}"; do wait "$p" || bad=1; done
pass=$(cat "$W"/*.res | grep -c '"status": "PASS"' || true)
want=$(python3 -c 'import json; print(len(json.load(open("binaric.json"))["tests"]))')
echo "$pass of $want manifest tests passed"; [ "$pass" = "$want" ] || bad=1
exit $bad
