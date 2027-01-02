#!/bin/bash
# SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
# SPDX-License-Identifier: MIT
# Imports every module into .binaric (callees first), checks the five programs for native use and builds them, stripped,
# into dist/. Prints their sizes before and after stripping.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
mkdir -p dist
for d in lib/vendor_json lib/vendor_js lib/bcanon_head lib/bcanon_ingest lib/bcanon_admit lib/bcanon_serve lib/bcanon_wait lib/bcanon_relay lib/bcanon_peer lib/bcanon_waiting bin test; do
  binaric project import-dir "$d" --store .binaric > /dev/null
done
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
one() {
  binaric check --native "bin/$1.sexpr" > /dev/null
  binaric compile "bin/$1.sexpr" -o "$W/$1" > /dev/null
  binaric compile --strip "bin/$1.sexpr" -o "dist/$1" > /dev/null
  echo "$1: $(stat -c %s "$W/$1") bytes, $(stat -c %s "dist/$1") stripped"; }
pids=()
for b in bcanon_serve bcanon_ingest bcanon_relay bcanon_peer bcanon_waiting; do one "$b" & pids+=($!); done
for p in "${pids[@]}"; do wait "$p"; done
