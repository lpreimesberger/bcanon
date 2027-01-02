#!/bin/bash
# SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
# SPDX-License-Identifier: MIT
# End-to-end test of dist/bcanon_ingest and dist/bcanon_serve on loopback. Fixtures come from the real `binaric`
# CLI, and every published state is checked by tests/verifier, which shares no code with Binaric.
#   tests/integration_relay.sh              everything (needs the two binaries: run build.sh first)
#   tests/integration_relay.sh --fixtures   only make the fixtures and check them
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT=$PWD
W=$(mktemp -d); SERVER=
cleanup() { if [ -n "$SERVER" ]; then kill "$SERVER" 2>/dev/null || true; fi; rm -rf "$W"; }
trap cleanup EXIT
D=$W/data; F=$D/in; K=$W/keys
mkdir -p "$F" "$K"

PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $1"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '${2:0:200}', want '${3:0:200}'"; fi; }
finish() { echo "$PASS passed, $FAIL failed"; [ "$FAIL" = 0 ]; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

cargo build --quiet --release --offline --manifest-path tests/verifier/Cargo.toml ||
  cargo build --quiet --release --manifest-path tests/verifier/Cargo.toml
V=$ROOT/tests/verifier/target/release/bcanon-verifier

# ---- fixtures -----------------------------------------------------------------------------------------------
cd "$W"
q() { "$@" > "$W/last.out" 2>&1 || { cat "$W/last.out"; echo "fixture command failed: $*"; exit 1; }; }
q binaric key create --slot relay --alg ml_dsa_87 --backend "file://$K/relay.hex"
q binaric key create --slot relay --alg ml_dsa_87 --backend "file://$K/other.hex"
q binaric bundle keygen -o "$K/author" --with-disclosure-kem
q binaric bundle keygen -o "$K/ed" --alg ed25519
for n in 1 2; do
  printf '(program [] ((%%x i64)) -> (i64)\n  (results (prim add %%x %s)))\n' "$n" > "inc$n.sexpr"
  q binaric store put "inc$n.sexpr" --name "inc$n" --store "$W/store"
  q binaric store export "inc$n" --store "$W/store" -o "$F/inc$n.bnr"
  q binaric bundle sign "$F/inc$n.bnr" --key "$K/author.bkey.json"
done
CELL=$(binaric store list --store "$W/store" | grep -o '"inc1": "[0-9a-f]*"' | cut -d'"' -f4)
binaric bundle inspect "$F/inc1.bnr" > inspect.json; BUNDLE_ID=$(field inspect.json bundle_id)
record() { binaric pkg record "${5:-$F/inc1.bnr}" --key "$K/$1.bkey.json" --name demo/inc --seq "$2" --license MIT \
  --copyright "Copyright (c) 2026 Test" --summary "$3" -o "$F/$4"; }
record author 1 'quotes "x", back\slash, tab	and é' inc.pkg.json > record.json; RECORD_ID=$(field record.json record_digest)
q binaric pkg retract "$CELL" --severity security --reason "wrong result" --key "$K/author.bkey.json" --seq 1 -o "$F/retract.json"
q binaric advisory create --target "$CELL" --severity bug --title T --description D --key "$K/author.bkey.json" --seq 1 -o "$F/advisory.json"
q binaric advisory runtime-create --component binaric --affected-before 0.1+9 --severity bug --title T --description D \
  --key "$K/author.bkey.json" --seq 1 -o "$F/runtime.json"
msg() { # kind, payload file, name, [key]
  q binaric msg sign "$2" --kind "$1" --key "$K/${4:-author}.bkey.json" --seq 1 -o "$F/$3"; }
q binaric advisory respond "$F/advisory.json" --status disputed --rationale "It is right" --key "$K/author.bkey.json" --seq 1 -o "$F/response.json"
retraction() { printf '{"target_hash":"%s","severity":"bug","reason":"%s","seq":%s}' "$CELL" "$1" "${2:-1}"; } # reason, [seq]
retraction small > p; msg retract p small.json; msg retract p ed.json ed
for kind in gossip note review vouch mute_list; do msg "$kind" p "$kind.json"; done
q binaric msg seal "$F/small.json" --to "$K/author.bpub.json" -o "$F/sealed.json"
head -c 200000 /dev/zero | tr '\0' 'a' > p; msg advisory p text_advisory.json; msg retract p big_retract.json
base64 -d > p <<< iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR42mP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC; msg advisory p png_advisory.json
retraction spaced | sed 's/,/, /' > p; msg retract p spaced.json
# Sound payloads under another seq or kind than they say. Once the envelope says the same, only the signature is wrong.
retraction other 2 > p; msg retract p other_seq.json
printf '{"target_hash":"%s","severity":"bug","title":"T","description":"D","seq":1}' "$CELL" > p; msg retract p other_kind.json
for i in $(seq 1 105); do retraction "number $i" > p; msg retract p "n$i.json"; done

python3 - "$F" <<'P'
import json, struct, sys
d = sys.argv[1] + "/"
rd = lambda n: open(d + n, "rb").read()
def wr(n, b): open(d + n, "wb").write(b)
# Trailing white space keeps a JSON document valid, so only its size can be the reason to refuse it.
for src, size, name in [("inc.pkg.json", 256 << 10, "record"), ("retract.json", 64 << 10, "retract"), ("response.json", 64 << 10, "response"),
                        ("advisory.json", 1 << 20, "advisory"), ("runtime.json", 1 << 20, "runtime")]:
    wr(f"max_{name}.json", rd(src).ljust(size)); wr(f"over_{name}.json", rd(src).ljust(size + 1))
# A bundle grown to an exact size by one more ancillary section, which the format allows.
def grow(b, size):
    n, = struct.unpack_from("<H", b, 14)
    rows = [struct.unpack_from("<HQQ", b, 16 + 18 * i) for i in range(n)]
    pad = size - len(b) - 18
    rows = [(k, o + 18, l) for k, o, l in rows] + [(0x80F0, len(b) + 18, pad)]
    return b[:14] + struct.pack("<H", n + 1) + b"".join(struct.pack("<HQQ", *r) for r in rows) + b[16 + 18 * n:] + bytes(pad)
wr("witness.bnr", grow(rd("inc1.bnr"), 100000)) # for an advisory of more than 400 KB
wr("max.bnr", grow(rd("inc2.bnr"), 4 << 20)); wr("over.bnr", grow(rd("inc2.bnr"), (4 << 20) + 1))
b = rd("inc1.bnr"); at, = struct.unpack_from("<Q", b, 16 + 18 * 2 + 2); assert struct.unpack_from("<H", b, 52)[0] == 3
wr("flip.bnr", b[:at + 30] + bytes([b[at + 30] ^ 1]) + b[at + 31:]); wr("trail.bnr", b + b"x"); wr("magic.bnr", b"X" + b[1:]); wr("short.bnr", b[:-1])
def edit(src, out, f):
    j = json.loads(rd(src)); f(j); wr(out, json.dumps(j, ensure_ascii=False).encode())
flip = lambda h: h[:200] + ("0" if h[200] != "0" else "1") + h[201:]
edit("small.json", "msg_sig.json", lambda j: j.update(sig_hex=flip(j["sig_hex"])))
edit("small.json", "msg_payload.json", lambda j: j.update(payload_hex="00" + j["payload_hex"][2:]))
edit("other_kind.json", "msg_kind.json", lambda j: j.update(kind="advisory"))
edit("other_seq.json", "msg_seq.json", lambda j: j.update(seq=2))
edit("small.json", "msg_fp.json", lambda j: j.update(signer_fingerprint_sha256="0" * 64))
edit("small.json", "msg_extra.json", lambda j: j.update(extra=1))
edit("small.json", "msg_sealed.json", lambda j: j.update(format="binaric-msg-sealed-v1"))
edit("inc.pkg.json", "rec_sig.json", lambda j: j["signature"].update(sig_hex=flip(j["signature"]["sig_hex"])))
edit("inc.pkg.json", "rec_name.json", lambda j: j.update(name="demo/other"))
edit("inc.pkg.json", "rec_bundle.json", lambda j: j.update(bundle_id="0" * 64))
edit("inc.pkg.json", "rec_fp.json", lambda j: j["author"].update(pubkey_sha256="0" * 64))
t = rd("small.json").decode(); wr("msg_dup.json", t.replace('"seq":', '"seq": 9, "seq":', 1).encode())
wr("garbage.json", b"{]"); wr("empty.json", b"")
P
printf '{"target_hash":"%s","args":["1"],"expected":{"kind":"wrong_output","detail":"[2]"}}' "$CELL" > p
q binaric advisory create --target "$CELL" --severity bug --title T --description D --witness p --embed-bundle "$F/witness.bnr" \
  --key "$K/author.bkey.json" --seq 2 -o "$F/big_advisory.json"
q binaric bundle sign "$F/inc1.bnr" --key "$K/ed.bkey.json" -o "$W/ed.bnr"
record ed 1 x ed.pkg.json "$W/ed.bnr" > /dev/null
is "verifier and CLI agree on the record digest" "$("$V" object record "$F/inc.pkg.json")" "$RECORD_ID"
is "verifier and CLI agree on the bundle id" "$("$V" object bundle "$F/inc1.bnr")" "$BUNDLE_ID"
if binaric bundle verify "$F/max.bnr" > /dev/null 2>&1; then ok "the 4 MiB bundle is valid to the CLI"; else bad "the 4 MiB bundle is invalid to the CLI"; fi
is "the 4 MiB bundle has the intended size" "$(stat -c %s "$F/max.bnr")" 4194304
for f in retract advisory runtime response small big_advisory n105; do
  if "$V" object msg "$F/$f.json" > /dev/null; then ok "verifier accepts $f"; else bad "verifier refuses $f"; fi
done
RETRACT_ID=$("$V" object msg "$F/retract.json"); BIG_ID=$("$V" object bundle "$F/max.bnr")
if [ "${1:-}" = --fixtures ]; then finish; exit; fi

# ---- ingest -------------------------------------------------------------------------------------------------
cd "$ROOT"
for b in bcanon_ingest bcanon_serve; do [ -x "dist/$b" ] || { echo "dist/$b is missing: run ./build.sh"; exit 1; }; done
KEY=$K/relay.hex
ingest_in() { local dir=$1; shift; timeout 60 dist/bcanon_ingest --fs-root "$dir" --key-slot "relay=file://$KEY" --binaric-end "$@"; }
tree() { (cd "$1" && find v1 relay.bpub.json -type f 2>/dev/null | LC_ALL=C sort | xargs -r sha256sum | sha256sum); }
seq_of() { field "$1/v1/log/head.json" seq; }
total_of() { field "$1/v1/log/head.json" total_entries; }
verified() { # name, [dir]
  local out; if out=$("$V" verify-tree "${2:-$D}" --trust "$D/relay.bpub.json" 2>&1); then ok "$1: independent verify"; else bad "$1: $out"; fi; }
accept_in() { # name, dir, arguments: one new entry and one new head
  local name=$1 dir=$2 s t; shift 2; s=$(seq_of "$dir"); t=$(total_of "$dir")
  if ingest_in "$dir" "$@" > "$W/o" 2> "$W/e"; then is "$name" "$(seq_of "$dir") $(total_of "$dir")" "$((s + 1)) $((t + 1))"
  else bad "$name: exit $? $(head -c 300 "$W/e")"; fi; }
accept() { local name=$1; shift; accept_in "$name" "$D" "$@"; verified "$name"; }
present() { # exit 0, nothing changes
  local name=$1 before; shift; before=$(tree "$D")
  if ingest_in "$D" "$@" > "$W/o" 2> "$W/e"; then is "$name" "$(tree "$D")" "$before"; else bad "$name: exit $? $(head -c 300 "$W/e")"; fi; }
refuse_in() { # non-zero exit, a message, nothing changes
  local name=$1 dir=$2 before code=0; shift 2; before=$(tree "$dir")
  ingest_in "$dir" "$@" > "$W/o" 2> "$W/e" || code=$?
  if [ "$code" = 0 ]; then bad "refuse $name: exit 0"
  elif [ "$code" = 124 ]; then bad "refuse $name: timed out"
  elif [ ! -s "$W/e" ]; then bad "refuse $name: no message"
  else is "refuse $name" "$(tree "$dir")" "$before"; fi; }
refuse() { local name=$1; shift; refuse_in "$name" "$D" "$@"; }
because() { if grep -qF -- "$1" "$W/e"; then ok "  because: ${1:0:60}"; else bad "  not because: $1: $(head -c 300 "$W/e")"; fi; }

if ingest_in "$D" --init-empty > "$W/o" 2> "$W/e"; then ok "init-empty"; else bad "init-empty: $(head -c 300 "$W/e")"; finish; exit 1; fi
verified "init-empty"
is "the empty head" "$(python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); print(j["seq"],j["total_entries"],j["head_chunk_index"],j["head_chunk_sha256"],j["prev_head_sha256"])' "$D/v1/log/head.json")" "1 0 0 None None"
refuse "a second init-empty" --init-empty
HEAD1=$(field "$D/v1/log/head.json" head_sha256)
accept "record" --kind record --file in/inc.pkg.json
is "prev_head_sha256 is the head before" "$(field "$D/v1/log/head.json" prev_head_sha256)" "$HEAD1"
accept "retract" --kind msg --file in/retract.json
accept "advisory" --kind msg --file in/advisory.json
refuse "bundle that no record names" --kind bundle --file in/max.bnr
accept "bundle" --kind bundle --file in/inc1.bnr
for f in "record/$RECORD_ID" "msg/$RETRACT_ID" "bundle/$BUNDLE_ID"; do
  if [ -f "$D/v1/$f" ]; then ok "stored as v1/${f:0:20}"; else bad "v1/$f is missing"; fi; done
if cmp -s "$F/inc1.bnr" "$D/v1/bundle/$BUNDLE_ID"; then ok "bundle is stored verbatim"; else bad "bundle is not stored verbatim"; fi
present "record again" --kind record --file in/inc.pkg.json
present "retract again" --kind msg --file in/retract.json
present "bundle again" --kind bundle --file in/inc1.bnr

accept "small retract" --kind msg --file in/small.json
accept "runtime_advisory" --kind msg --file in/runtime.json
rm -rf "$W/copy"; cp -a "$D" "$W/copy"
accept_in "advisory_response" "$W/copy" --kind msg --file in/response.json; verified "advisory_response" "$W/copy"
T=$(tree "$W/copy"); if ingest_in "$W/copy" --kind msg --file in/max_response.json > "$W/o" 2> "$W/e"; then is "advisory_response of exactly the limit" "$(tree "$W/copy")" "$T"
else bad "advisory_response of exactly the limit: $(head -c 300 "$W/e")"; fi
accept "advisory of 400 KB" --kind msg --file in/big_advisory.json
accept "bundle of exactly 4 MiB" --allow-legacy-bundles --kind bundle --file in/max.bnr
present "record of exactly 256 KiB" --kind record --file in/max_record.json
refuse "record over 256 KiB" --kind record --file in/over_record.json
for kind in retract advisory runtime; do
  present "$kind of exactly the limit" --kind msg --file "in/max_$kind.json"
  refuse "$kind over the limit" --kind msg --file "in/over_$kind.json"
done
refuse "advisory_response over the limit" --kind msg --file in/over_response.json; because "too large"
refuse "retract with a 200 KB payload" --kind msg --file in/big_retract.json; because "too large"
for kind in note review vouch mute_list; do refuse "$kind, a kind no longer taken" --kind msg --file "in/$kind.json"; because "unknown message kind"; done
refuse "200,000 letters a as an advisory" --kind msg --file in/text_advisory.json; because "advisory: payload is not valid JSON"
refuse "a PNG as an advisory" --kind msg --file in/png_advisory.json; because "advisory: payload is not valid JSON"
refuse "a payload with white space" --kind msg --file in/spaced.json; because "retract: payload must be compact JSON"
refuse "a payload with another seq" --kind msg --file in/other_seq.json; because "retract: seq must be the seq of the envelope"
refuse "a payload of another kind" --kind msg --file in/other_kind.json; because "retract: payload has an unknown field"
for f in msg_seq msg_kind; do refuse "msg $f" --kind msg --file "in/$f.json"; because "message signature is not valid"; done
refuse "bundle over 4 MiB" --allow-legacy-bundles --kind bundle --file in/over.bnr
refuse "a second valid bundle with the same id" --max-bundle-bytes 5000000 --allow-legacy-bundles --kind bundle --file in/over.bnr
refuse "bundle over a lower limit" --max-bundle-bytes 1000 --allow-legacy-bundles --kind bundle --file in/inc1.bnr
refuse "sealed message" --kind msg --file in/sealed.json
for f in msg_sealed msg_sig msg_payload msg_fp msg_extra msg_dup gossip ed garbage empty inc.pkg; do
  refuse "msg $f" --kind msg --file "in/$f.json"; done
for f in rec_sig rec_name rec_bundle rec_fp ed.pkg garbage empty small; do refuse "record $f" --kind record --file "in/$f.json"; done
for f in flip.bnr trail.bnr magic.bnr short.bnr small.json empty.json; do refuse "bundle $f" --allow-legacy-bundles --kind bundle --file "in/$f"; done
cp "$F/n1.json" "$W/outside.json"; ln -s "$W/outside.json" "$F/link.json"
refuse "missing file" --kind msg --file in/none.json
refuse "path with .." --kind msg --file ../outside.json
refuse "absolute path" --kind msg --file "$W/outside.json"
refuse "symbolic link out of the root" --kind msg --file in/link.json
refuse "directory" --kind msg --file in
refuse "unknown --kind" --kind gossip --file in/n1.json
refuse "--kind without --file" --kind msg
refuse "no arguments"
KEY=$K/other.hex; refuse "another relay key" --kind msg --file in/n1.json; KEY=$K/relay.hex
verified "after the refusals"

# ---- rollover and crash recovery ----------------------------------------------------------------------------
copy() { rm -rf "$W/copy"; cp -a "$D" "$W/copy"; }
LOG=v1/log; i=1
add_msgs() { # until the log has this many entries
  while [ "$(total_of "$D")" -lt "$1" ]; do
    ingest_in "$D" --kind msg --file "in/n$i.json" > "$W/o" 2> "$W/e" || { bad "message $i: $(head -c 300 "$W/e")"; finish; exit 1; }
    i=$((i + 1))
  done; }
entry() { printf '{"format":"binaric-canon-log-entry/1","log_seq":%s,"kind":"msg","id":"%064d","ingested_at":1}\n' "$1" 7; }
copy; entry "$(total_of "$D")" >> "$W/copy/$LOG/000000.jsonl"
accept_in "a crash left an unsigned entry" "$W/copy" --kind msg --file in/n105.json; verified "after that" "$W/copy"
add_msgs 100; verified "100 entries"
is "chunk 0 is full and alone" "$(cd "$D/$LOG" && echo *.jsonl) $(wc -l < "$D/$LOG/000000.jsonl")" "000000.jsonl 101"
SEALED=$(sha256sum < "$D/$LOG/000000.jsonl" | cut -d' ' -f1)
copy
{ printf '{"format":"binaric-canon-chunk-header/1","chunk_index":1,"prev_chunk_sha256":"%s"}\n' "$SEALED"; entry 100; } > "$W/copy/$LOG/000001.jsonl"
accept_in "a crash left an unsigned chunk" "$W/copy" --kind msg --file in/n105.json; verified "after that" "$W/copy"
add_msgs 101; verified "101 entries"
is "000000.jsonl did not change" "$(sha256sum < "$D/$LOG/000000.jsonl" | cut -d' ' -f1)" "$SEALED"
is "prev_chunk_sha256 is its SHA-256" "$(head -n 1 "$D/$LOG/000001.jsonl")" \
  "{\"format\":\"binaric-canon-chunk-header/1\",\"chunk_index\":1,\"prev_chunk_sha256\":\"$SEALED\"}"
add_msgs 103; verified "103 entries"
is "000000.jsonl still did not change" "$(sha256sum < "$D/$LOG/000000.jsonl" | cut -d' ' -f1)" "$SEALED"
present "an item of a sealed chunk again" --kind record --file in/inc.pkg.json

# Files that are in the way or damaged: never logged unseen, and repaired by ingesting the good file again.
N105=$("$V" object msg "$F/n105.json")
copy; echo garbage > "$W/copy/v1/msg/$N105"; accept_in "garbage where the object goes" "$W/copy" --kind msg --file in/n105.json
verified "after that" "$W/copy"
copy; mkdir "$W/copy/v1/msg/$N105"; code=0; ingest_in "$W/copy" --kind msg --file in/n105.json > /dev/null 2>&1 || code=$?
is "a directory where the object goes" "$code $(total_of "$W/copy")" "1 $(total_of "$D")"
for x in "record/$RECORD_ID record inc.pkg.json" "msg/$RETRACT_ID msg retract.json" "bundle/$BUNDLE_ID bundle inc1.bnr"; do
  read -r obj kind file <<< "$x"; copy; echo garbage > "$W/copy/v1/$obj"
  FLAG=(); case $x in bundle*) FLAG=(--allow-legacy-bundles);; esac
  ingest_in "$W/copy" --kind "$kind" --file "in/$file" "${FLAG[@]}" > "$W/o" 2>&1 || true
  is "a damaged logged $kind is restored" "$(tree "$W/copy")" "$(tree "$D")"
done
mkdir "$W/empty"; ingest_in "$W/empty" --init-empty > /dev/null; rm "$W/empty/v1/log/head.json"
refuse_in "init-empty after an empty relay lost its head" "$W/empty" --init-empty

copy; T=$(total_of "$W/copy"); pids=(); code=0
for n in 96 97 98 99 104 104 105 105; do
  ingest_in "$W/copy" --kind msg --file "in/n$n.json" > /dev/null 2>&1 & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || code=$?; done
is "eight ingests at once, six new items" "$code $(total_of "$W/copy")" "0 $((T + 6))"; verified "after that" "$W/copy"

tamper() { # name, python expression over the text t of a file, file
  copy; python3 -c 'import sys; p=sys.argv[1]; t=open(p).read(); u=eval(sys.argv[2]); assert u!=t; open(p,"w").write(u)' "$W/copy/$3" "$2"
  refuse_in "$1" "$W/copy" --kind msg --file in/n105.json; }
tamper "head.json with another seq" 't.replace("\"seq\":", "\"seq\":1", 1)' $LOG/head.json
tamper "head.json with another timestamp" 't.replace("\"timestamp_unix\":1", "\"timestamp_unix\":2", 1)' $LOG/head.json
tamper "head.json with a changed signature" '(lambda k: t[:k] + ("1" if t[k] == "0" else "0") + t[k + 1:])(t.index("\"signature_hex\":\"") + 300)' $LOG/head.json
tamper "head.json cut short" 't[:-20]' $LOG/head.json
tamper "a changed entry in the sealed chunk" 't.replace("\"ingested_at\":1", "\"ingested_at\":2", 1)' $LOG/000000.jsonl
tamper "an entry removed from the sealed chunk" '"\n".join(t.split("\n")[:50] + t.split("\n")[51:])' $LOG/000000.jsonl
tamper "an entry appended to the sealed chunk" 't + t.split("\n")[1] + "\n"' $LOG/000000.jsonl
tamper "a changed entry in the tail chunk" 't.replace("\"ingested_at\":1", "\"ingested_at\":2", 1)' $LOG/000001.jsonl
tamper "a changed link in the tail chunk" 't.replace("_sha256\":\"", "_sha256\":\"0", 1)' $LOG/000001.jsonl
copy; rm "$W/copy/$LOG/000000.jsonl"; refuse_in "a missing sealed chunk" "$W/copy" --kind msg --file in/n105.json
copy; rm "$W/copy/$LOG/head.json"; refuse_in "a log without its head" "$W/copy" --kind msg --file in/n105.json
refuse_in "init-empty on a log without its head" "$W/copy" --init-empty

# ---- HTTP ---------------------------------------------------------------------------------------------------
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
URL=http://127.0.0.1:$PORT; BEFORE=$(tree "$D")
dist/bcanon_serve --fs-root "$D" --binaric-end 127.0.0.1 "$PORT" 0 > "$W/serve.log" 2>&1 & SERVER=$!
for _ in $(seq 50); do if (exec 3<> "/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then break; fi; sleep 0.1; done
http() { curl -sS --path-as-is --max-time 20 -D "$W/h" -o "$W/b" -w '%{http_code}' "$@" || true; }
hdr() { tr -d '\r' < "$W/h" | awk -v n="$1" 'BEGIN { FS = ": " } tolower($1) == tolower(n) { sub(/^[^:]*: /, ""); print }'; }
IMMUTABLE="public, max-age=31536000, immutable"
endpoint() { # path, file, content type, cache control, etag
  local st; : > "$W/b"; st=$(http "$URL$1")
  is "GET ${1:0:30}" "$st|$(hdr Content-Type)|$(hdr Cache-Control)|$(hdr Content-Length)" "200|$3|$4|$(stat -c %s "$2")"
  if cmp -s "$W/b" "$2"; then ok "  body"; else bad "  body of $1 differs from its file"; fi
  if [ -n "$5" ]; then is "  ETag" "$(hdr ETag)" "\"$5\""; fi
  : > "$W/b"; st=$(http -I "$URL$1")
  is "  HEAD" "$st|$(hdr Content-Length)|$(hdr ETag)" "200|$(stat -c %s "$2")|${5:+\"$5\"}"
  if [ -n "$5" ]; then
    : > "$W/b"; st=$(http -H "If-None-Match: \"$5\"" "$URL$1"); is "  If-None-Match" "$st|$(stat -c %s "$W/b")|$(hdr ETag)" "304|0|\"$5\""
    st=$(http -H "if-none-match: \"x\", W/\"$5\"" "$URL$1"); is "  If-None-Match with a list" "$st" 304
    st=$(http -H 'If-None-Match: "0000"' "$URL$1"); is "  If-None-Match with another tag" "$st" 200
  fi; }
endpoint /v1/log/head "$D/$LOG/head.json" application/json no-cache "$(field "$D/$LOG/head.json" head_sha256)"
endpoint /v1/log/000000.jsonl "$D/$LOG/000000.jsonl" application/x-ndjson "$IMMUTABLE" "$SEALED"
endpoint /v1/log/000001.jsonl "$D/$LOG/000001.jsonl" application/x-ndjson no-cache "$(field "$D/$LOG/head.json" head_chunk_sha256)"
endpoint "/v1/record/$RECORD_ID" "$D/v1/record/$RECORD_ID" application/json "$IMMUTABLE" "$RECORD_ID"
endpoint "/v1/msg/$RETRACT_ID" "$D/v1/msg/$RETRACT_ID" application/json "$IMMUTABLE" "$RETRACT_ID"
endpoint "/v1/bundle/$BUNDLE_ID" "$D/v1/bundle/$BUNDLE_ID" application/octet-stream "$IMMUTABLE" "$BUNDLE_ID"
endpoint "/v1/bundle/$BIG_ID" "$F/max.bnr" application/octet-stream "$IMMUTABLE" "$BIG_ID"

NONE=$(printf '%064d' 0); UPPER=$(echo "$RETRACT_ID" | tr a-f A-F)
while read -r want path; do is "GET ${path:0:60}" "$(http "$URL$path")" "$want"; done <<P
400 /v1/msg/../log/head
400 /v1/msg/..%2flog%2fhead
400 /v1/msg/%2e%2e/log/head
400 /v1/msg/..%5c..%5crelay.bpub.json
400 /v1/msg/..\\..\\relay.bpub.json
400 /../../etc/passwd
400 /v1/log/../../relay.bpub.json
400 /v1/log/head.json
400 /v1/log/0.jsonl
400 /v1/log/0000000.jsonl
400 /v1/log/00000a.jsonl
400 /v1/log/000000.jsonl.bak
400 /v1/log/000000.json
400 /v1/msg/$UPPER
400 /v1/msg/${RETRACT_ID:1}
400 /v1/msg/${RETRACT_ID}0
400 /v1/msg/g${RETRACT_ID:1}
400 /v1/msg/
400 /v1/record/abc
400 /v1/bundle/$BUNDLE_ID/
404 /v1/msg/$NONE
404 /v1/record/$NONE
404 /v1/bundle/$NONE
404 /v1/log/000002.jsonl
404 /v1/log/999999.jsonl
404 /v1/msg/$RECORD_ID
404 /
404 /relay.bpub.json
404 /in/small.json
P
for m in POST PUT DELETE PATCH OPTIONS; do is "$m" "$(http -X "$m" "$URL/v1/log/head")" 405; done
is "POST with a body" "$(http --data x=1 "$URL/v1/msg/$RETRACT_ID")" 405
is "HEAD of a missing object" "$(http -I "$URL/v1/msg/$NONE")" 404
if out=$("$V" verify-url "$URL" --trust "$D/relay.bpub.json" 2>&1); then ok "independent verify over HTTP"; else bad "verify-url: $out"; fi
UPLOAD=$(python3 - "$PORT" <<'P'
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10)
s.sendall(b"POST /v1/log/head HTTP/1.1\r\nHost: x\r\nContent-Length: 300000\r\n\r\n" + b"x" * 200000)
t = time.monotonic(); got = b""
while d := s.recv(65536): got += d
head, body = got.split(b"\r\n\r\n")
whole = b"Content-Length: %d\r\n" % len(body) in head
print(got.split(b" ")[1].decode(), whole, "at once" if time.monotonic() - t < 0.7 else "late")
P
)
is "an unfinished upload gets its whole answer at once" "$UPLOAD" "405 True at once"
exec 4<> "/dev/tcp/127.0.0.1/$PORT"; printf 'GET /v1/' >&4
is "an idle client does not block others" "$(http "$URL/v1/log/head")" 200; exec 4>&-
CODES=$(seq 40 | xargs -P 20 -I{} curl -sS --max-time 20 -o /dev/null -w '%{http_code}\n' "$URL/v1/bundle/$BIG_ID" | sort | uniq -c | xargs)
is "40 downloads of 4 MiB, 20 at a time" "$CODES" "40 200"
LIMIT=$(python3 - "$PORT" "$SERVER" <<'P'
import socket, sys, time
held = []
for _ in range(340):  # more than the limit, fewer than the limit and the listen queue together
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1]))); s.sendall(b"GET /"); held.append(s)
time.sleep(1)
n = int(next(l for l in open(f"/proc/{sys.argv[2]}/status") if l.startswith("Threads:")).split()[1])
print("limited" if 200 < n <= 260 else f"{n} threads")
P
)
is "340 idle clients get at most 256 tasks" "$LIMIT" limited
is "the server answers once they are gone" "$(http "$URL/v1/log/head")" 200
is "serving changed nothing" "$(tree "$D")" "$BEFORE"

# An entry on disk that no head covers yet, as between the two writes of an ingest, must not be served.
TAIL=$(sha256sum < "$D/$LOG/000001.jsonl"); cp "$D/$LOG/000001.jsonl" "$W/tail"; entry "$(total_of "$D")" >> "$D/$LOG/000001.jsonl"
http "$URL/v1/log/000001.jsonl" > /dev/null; is "an unsigned tail entry is not served" "$(sha256sum < "$W/b")" "$TAIL"
cp "$W/tail" "$D/$LOG/000001.jsonl"

if binaric canon help 2>&1 | grep -q -- --relay; then
  if timeout 120 binaric canon sync --relay "$URL" --trust "$D/relay.bpub.json" --cache "$W/cache" > "$W/o" 2>&1; then ok "binaric canon sync --relay"
  else bad "binaric canon sync --relay: $(tail -c 500 "$W/o")"; fi
else echo "SKIP binaric canon sync --relay: $(binaric --version | head -n 1) has no --relay (v0.29 client not landed)"; fi
finish
