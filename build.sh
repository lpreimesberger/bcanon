#!/bin/bash
# SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
# SPDX-License-Identifier: MIT
# Imports every module into .binaric (callees first) and builds both native binaries into dist/.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
mkdir -p dist
for d in lib/vendor_json lib/vendor_js lib/bcanon_head lib/bcanon_ingest lib/bcanon_serve bin test; do
  binaric project import-dir "$d" --store .binaric > /dev/null
done
for b in bcanon_ingest bcanon_serve; do
  binaric check --native "bin/$b.sexpr" --store .binaric > /dev/null
  binaric compile "bin/$b.sexpr" --store .binaric -o "dist/$b" > /dev/null
  strip -o "dist/$b.stripped" "dist/$b"
  echo "$b: $(stat -c %s "dist/$b") bytes, $(stat -c %s "dist/$b.stripped") stripped"
done
