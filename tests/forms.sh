#!/bin/bash
# SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
# SPDX-License-Identifier: MIT
# Runs the vectors of the message forms (or the .jsonl file given) through the relay's own check, and compares each answer
# with the one in the file, which the independent verifier gives too. Run build.sh first.
set -euo pipefail
FILE=$(realpath "${1:-$(dirname "${BASH_SOURCE[0]}")/verifier/vectors/forms.jsonl}")
cd "$(dirname "${BASH_SOURCE[0]}")/.."
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
binaric compile test/t_form_vectors.sexpr --store .binaric -o "$W/run" > "$W/log" 2>&1 || { cat "$W/log"; exit 1; }
python3 - "$FILE" "$W" <<'PY'
import json, struct, subprocess, sys
kinds = {"advisory": 1, "runtime_advisory": 2, "advisory_response": 3, "retract": 4}
cases = [v for v in map(json.loads, open(sys.argv[1])) if v["kind"] in kinds]
with open(f"{sys.argv[2]}/forms.bin", "wb") as f:
    for v in cases:
        p = bytes.fromhex(v["payload_hex"])
        f.write(struct.pack("<BQI", kinds[v["kind"]], v["seq"], len(p)) + p)
r = subprocess.run([f"{sys.argv[2]}/run", "--fs-root", sys.argv[2]], capture_output=True, text=True)
got = r.stdout.splitlines()[:len(cases)]
bad = [(v, g) for v, g in zip(cases, got) if (g == "ok") != v["ok"]]
for v, g in bad:
    print(f"FAIL {v['kind']}: {v['name']}: want {'ok' if v['ok'] else 'a refusal'}, got {g}")
print(f"{len(got) - len(bad)} of {len(cases)} message form vectors agree")
sys.exit(bool(bad) or r.returncode != 0 or len(got) != len(cases) or not cases)
PY
