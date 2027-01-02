#!/bin/bash
# SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
# SPDX-License-Identifier: MIT
# End-to-end test of phase 2 on loopback: submission, takedown receipts and peering. Fixtures come from the real
# `binaric` CLI; logs and receipts are checked by tests/verifier, which shares no code with Binaric. The sections have
# their own data directories and ports and run at the same time; the rate limit section takes a minute by design.
#   tests/integration_phase2.sh                     everything (run build.sh first; DIST=<dir> for other binaries)
#   tests/integration_phase2.sh --fixtures          only make the fixtures and check them
#   tests/integration_phase2.sh submit peer ...     only some of: submit bundle ed25519 response forms rollover rate peer breakers waiting waitpeer waitkill
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT=$PWD; DIST=$(realpath -m "${DIST:-dist}")
W=$(mktemp -d); : > "$W/pids"
cleanup() { local p; while read -r p; do kill "$p" 2> /dev/null || true; done < "$W/pids"; rm -rf "$W"; }
trap cleanup EXIT
F=$W/in; K=$W/keys; mkdir -p "$F" "$K"

ok() { echo "PASS $1"; }
bad() { echo "FAIL $1"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '${2:0:300}', want '${3:0:300}'"; fi; }
yes() { local n=$1; shift; if "$@" > /dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
no() { local n=$1; shift; if "$@" > /dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

cargo build --quiet --release --offline --manifest-path tests/verifier/Cargo.toml ||
  cargo build --quiet --release --manifest-path tests/verifier/Cargo.toml
V=$ROOT/tests/verifier/target/release/bcanon-verifier

# ---- fixtures -----------------------------------------------------------------------------------------------
cd "$W"
q() { local o; o=$("$@" 2>&1) || { echo "$o"; echo "fixture command failed: $*"; exit 1; }; }
q binaric key create --slot relay --alg ml_dsa_87 --backend "file://$K/relay.hex"
q binaric key create --slot relay --alg ml_dsa_87 --backend "file://$K/other.hex"
q binaric key create --slot relay --alg ml_dsa_87 --backend "file://$K/third.hex"
q binaric bundle keygen -o "$K/author" --with-disclosure-kem
q binaric bundle keygen -o "$K/out"
q binaric bundle keygen -o "$K/ed" --alg ed25519
AUTHOR_FP=$(field "$K/author.bpub.json" pubkey_sha256); OUT_FP=$(field "$K/out.bpub.json" pubkey_sha256); ED_FP=$(field "$K/ed.bpub.json" pubkey_sha256)
bundle() { # cell number, name, [key]
  printf '(program [] ((%%x i64)) -> (i64)\n  (results (prim add %%x %s)))\n' "$1" > "$2.sexpr"
  q binaric store put "$2.sexpr" --name "$2" --store "$W/store"
  q binaric store export "$2" --store "$W/store" -o "$F/$2.bnr"; cp "$F/$2.bnr" "$F/$2.unsigned.bnr"
  q binaric bundle sign "$F/$2.bnr" --key "$K/${3:-author}.bkey.json"; }
record() { q binaric pkg record "$F/$1.bnr" --key "$K/${3:-author}.bkey.json" --name "demo/$1" --seq 1 --license MIT \
  --copyright "Copyright (c) 2026 Test" --summary "a \"quoted\" é" -o "$F/$2"
  # The same as a CLI before v0.33 made it.
  "$V" unpin-record "$F/$2" "$K/${3:-author}.bkey.json" > "$F/legacy.$2"; }
bundle 1 one; bundle 2 two; bundle 3 orphan; bundle 4 foreign out; bundle 5 edone ed; bundle 6 six; bundle 7 seven
record one one.pkg.json
if ! grep -q bundle_file_blake3 "$F/one.pkg.json"; then echo "the tests need the CLI of binaric v0.33 (0.1+59) or later"; exit 1; fi
record two two.pkg.json; record foreign foreign.pkg.json out; record edone ed.pkg.json ed
CELL=$(binaric store list --store "$W/store" | grep -o '"one": "[0-9a-f]*"' | cut -d'"' -f4)
q binaric bundle sign "$F/two.unsigned.bnr" --key "$K/out.bkey.json" -o "$F/two.foreign.bnr"
q binaric bundle sign "$F/six.bnr" --key "$K/out.bkey.json" # now signed by both
record six six.pkg.json; record seven seven.pkg.json; record two.foreign two_out.pkg.json out
# The same bundle signed and recorded once more by the same author, as by a release in which no program changed.
q binaric bundle sign "$F/one.unsigned.bnr" --key "$K/author.bkey.json" -o "$F/one.again.bnr"
q binaric pkg record "$F/one.again.bnr" --key "$K/author.bkey.json" --name demo/one --seq 2 --license MIT --copyright "Copyright (c) 2026 Test" -o "$F/one_again.pkg.json"
q binaric pkg record "$F/one.bnr" --key "$K/author.bkey.json" --name demo/one --seq 3 --license MIT --copyright "Copyright (c) 2026 Test" -o "$F/one_same.pkg.json"
q binaric bundle sign "$F/one.unsigned.bnr" --key "$K/out.bkey.json" -o "$F/one.foreign.bnr"
q binaric pkg record "$F/one.foreign.bnr" --key "$K/out.bkey.json" --name demo/one --seq 1 --license MIT --copyright "Copyright (c) 2026 Test" -o "$F/one_out.pkg.json"
q binaric pkg retract "$CELL" --severity security --reason "wrong result" --key "$K/author.bkey.json" --seq 1 -o "$F/retract.json"
q binaric advisory create --target "$CELL" --severity bug --title T --description D --key "$K/author.bkey.json" --seq 1 -o "$F/advisory.json"
q binaric advisory runtime-create --component binaric --affected-before 0.1+9 --severity bug --title T --description D \
  --key "$K/author.bkey.json" --seq 1 -o "$F/runtime.json"
msg() { # payload, kind, name, [key]
  q binaric msg sign "$1" --kind "$2" --key "$K/${4:-author}.bkey.json" --seq 1 -o "$F/$3.json"; }
q binaric advisory respond "$F/advisory.json" --status disputed --rationale $'It is right.\n\tSee "one".' --superseded-by "$CELL" --key "$K/author.bkey.json" --seq 1 -o "$F/response.json"
retraction() { printf '{"target_hash":"%s","severity":"bug","reason":"%s","seq":1}' "$CELL" "$1"; }
retraction small > p; msg p retract small; msg p retract outmsg out; msg p retract edmsg ed
for x in gossip note review vouch mute_list; do msg p "$x" "$x"; done
q binaric msg seal "$F/small.json" --to "$K/author.bpub.json" -o "$F/sealed.json"
# Messages that break their form: what an archive of free text would look like, and one small thing wrong in each kind.
head -c 200000 /dev/zero | tr '\0' 'a' > big; msg big advisory text_advisory; msg big retract big_retract
base64 -d > png <<< iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR42mP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC; msg png advisory png_advisory
printf '{"target_hash":"%s","severity":"bug","title":"","description":"D","seq":1}' "$CELL" > p; msg p advisory form_advisory
printf '{"component":"binaric","affected_before":"0.1+DEV","severity":"bug","title":"T","description":"D","seq":1}' > p; msg p runtime_advisory form_runtime
printf '{"advisory_hash":"%s","status":"fixed","rationale":"R","seq":1}' "$CELL" > p; msg p advisory_response form_response
retraction bad | sed 's/"bug"/"low"/' > p; msg p retract form_retract; msg p retract form_outmsg out
# Of a signer that no allowlist has at first.
for i in $(seq 20); do retraction "strange $i" > p; msg p retract "x$i" out; done
retraction urgent | sed 's/"bug"/"security"/' > p; msg p retract xsec out
record six six_out.pkg.json out
q binaric pkg record "$F/foreign.bnr" --key "$K/out.bkey.json" --name demo/bidi --seq 1 --license MIT --copyright "Copyright (c) 2026 Test" --summary $'a\u202eb' -o "$F/bidi.pkg.json"
q binaric pkg record "$F/foreign.bnr" --key "$K/out.bkey.json" --name demo/foreign --seq 2 --license MIT --copyright "Copyright (c) 2026 Test" --summary more -o "$F/third_out.pkg.json"
MSGS=140
for i in $(seq $MSGS); do retraction "number $i" > "p$i"; done
seq $MSGS | xargs -P 8 -I{} binaric msg sign p{} --kind retract --key "$K/author.bkey.json" --seq 1 -o "$F/n{}.json" > /dev/null

python3 - "$F" <<'P'
import json, struct, sys
d = sys.argv[1] + "/"
rd = lambda n: open(d + n, "rb").read()
def wr(n, b): open(d + n, "wb").write(b)
def edit(src, out, f):
    j = json.loads(rd(src)); f(j); wr(out, json.dumps(j, ensure_ascii=False).encode())
flip = lambda h: h[:100] + ("0" if h[100] != "0" else "1") + h[101:]
for n in ["small", "outmsg", "edmsg", "form_retract"]:
    edit(n + ".json", n + ".badsig.json", lambda j: j.update(sig_hex=flip(j["sig_hex"])))
for n in ["one", "foreign", "ed"]:
    edit(n + ".pkg.json", n + ".badsig.pkg.json", lambda j: j["signature"].update(sig_hex=flip(j["signature"]["sig_hex"])))
edit("small.json", "msg_sealed.json", lambda j: j.update(format="binaric-msg-sealed-v1"))
edit("small.json", "msg_payload.json", lambda j: j.update(payload_hex="00" + j["payload_hex"][2:]))
# Trailing white space keeps a document valid, so only its size can be the reason to refuse it.
for src, size, name in [("one.pkg.json", 256 << 10, "record"), ("response.json", 64 << 10, "response"), ("retract.json", 64 << 10, "retract"),
                        ("advisory.json", 1 << 20, "advisory"), ("runtime.json", 1 << 20, "runtime")]:
    wr(f"max_{name}.json", rd(src).ljust(size)); wr(f"over_{name}.json", rd(src).ljust(size + 1))
b = rd("two.bnr"); n, = struct.unpack_from("<H", b, 14)
rows = [struct.unpack_from("<HQQ", b, 16 + 18 * i) for i in range(n)]
at = next(o + l - 100 for k, o, l in rows if k == 0x8002)
wr("two.broken.bnr", b[:at] + bytes([b[at] ^ 1]) + b[at + 1:])
at = next(o + 30 for k, o, l in rows if k == 3)
wr("two.damaged.bnr", b[:at] + bytes([b[at] ^ 1]) + b[at + 1:])
# An advisory of more than 400 KB: a witness with a bundle and long arguments.
adv = json.loads(bytes.fromhex(json.loads(rd("advisory.json"))["payload_hex"])); one = rd("one.bnr"); n1, = struct.unpack_from("<H", one, 14)
def padded(n): return one[:14] + struct.pack("<H", n1 + 1) + b"".join(struct.pack("<HQQ", k, o + 18, l) for k, o, l in (struct.unpack_from("<HQQ", one, 16 + 18 * i) for i in range(n1))) \
    + struct.pack("<HQQ", 0x9000, len(one) + 18, n) + one[16 + 18 * n1:] + bytes(n)
adv["witness"] = {"target_hash": adv["target_hash"], "store_bundle_hex": padded(60000).hex(), "args": ["x" * 65536], "fuel": 10000, "expected": {"kind": "trap", "detail": "x"}}
open("big", "w").write(json.dumps(adv, separators=(",", ":")))
# 123400 bytes of payload make an envelope of just under 256 KiB.
adv["witness"]["store_bundle_hex"] = padded(1000).hex()
adv["witness"]["store_bundle_hex"] = padded(1000 + (123400 - len(json.dumps(adv, separators=(",", ":")))) // 2).hex()
open("below", "w").write(json.dumps(adv, separators=(",", ":")))
wr("garbage.json", b"{]"); wr("over.bnr", bytes((4 << 20) + 1))
def pack(parts, table=lambda rows: rows): # (kind, bytes) in file order, and a change of the table
    at = 16 + 18 * len(parts); rows = []
    for k, d in parts: rows.append((k, at, len(d))); at += len(d)
    return b[:14] + struct.pack("<H", len(parts)) + b"".join(struct.pack("<HQQ", *x) for x in table(rows)) + b"".join(d for _, d in parts)
def parts_of(x): return [(k, x[o:o + l]) for k, o, l in (struct.unpack_from("<HQQ", x, 16 + 18 * i) for i in range(struct.unpack_from("<H", x, 14)[0]))]
def one_sig(parts, alg, pk, sig): # one more signature
    return [(k, struct.pack("<I", struct.unpack_from("<I", d)[0] + 1) + d[4:] + struct.pack("<HI", alg, len(pk)) + pk + struct.pack("<I", len(sig)) + sig if k == 0x8002 else d) for k, d in parts]
two = parts_of(b); assert pack(two) == b
wr("two.dupkind.bnr", pack(two + [(0x9000, b"a"), (0x9000, b"b")]))
wr("two.critical.bnr", pack(two + [(5, b"a")]))
wr("two.nosigs.bnr", pack([(k, struct.pack("<I", 0) if k == 0x8002 else d) for k, d in two]))
wr("two.cutsig.bnr", pack([(k, d[:-1] if k == 0x8002 else d) for k, d in two]))
wr("two.badroots.bnr", pack([(k, d + b"x" if k == 1 else d) for k, d in two]))
wr("two.extrabad.bnr", pack(one_sig(two, 1, bytes(32), bytes(64))))
# What the format allows: the table in any order, two signers, and a signature of an unknown algorithm.
six = parts_of(rd("six.bnr"))
for i in range(14): six = one_sig(six, 9, b"pk", b"sig")
wr("six.odd.bnr", pack(six, lambda rows: rows[::-1]))
# The author's signature holds in all of these, as it covers only the roots.
wr("two.manysigs.bnr", pack([(k, struct.pack("<I", 17) + d[4:] + 16 * struct.pack("<HII", 9, 0, 0) if k == 0x8002 else d) for k, d in two]))
wr("two.imports.bnr", pack([(k, d + b"x" if k == 4 else d) for k, d in two]))
wr("two.meta.bnr", pack(two + [(0x8004, b"\xff")])); wr("two.sidecar.bnr", pack(two + [(0x9000, b"a")]))
j = json.loads(rd("seven.pkg.json")); h = j["bundle_file_blake3"]
for n, v in [("upper", h.upper()), ("short", h[:-1]), ("long", h + "0"), ("other", flip(h + "0" * 64)[:63] + ("0" if h[63] != "0" else "1")), ("empty", ""), ("null", None)]:
    wr(f"seven.{n}.pkg.json", json.dumps({**j, "bundle_file_blake3": v}).encode())
del j["bundle_file_blake3"]; wr("seven.removed.pkg.json", json.dumps(j).encode())
e = parts_of(rd("edone.bnr")); wr("edone.sidecar.bnr", pack(e + [(0x9000, b"a")]))
P
msg big advisory big_advisory; msg big advisory big_out out
msg below advisory below_out out
id() { "$V" object "$1" "$F/$2"; }
cli_id() { binaric msg verify "$F/$1" --trust "$K/author.bpub.json" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["message_id"])'; }
REC=$(id record one.pkg.json); BUN=$(id bundle one.bnr); REC2=$(id record two.pkg.json); BUN2=$(id bundle two.bnr)
RETRACT=$(id msg retract.json); ADV=$(id msg advisory.json); RUNTIME=$(id msg runtime.json);
OUTMSG=$(id msg outmsg.json); RESPONSE=$(cli_id response.json); OUTREC=$(id record foreign.pkg.json); OUTBUN=$(id bundle foreign.bnr)
"$V" pin-record "$F/legacy.six.pkg.json" "$F/six.odd.bnr" "$K/author.bkey.json" > "$F/six.pkg.json"
if ! binaric bundle verify "$F/six.odd.bnr" > /dev/null 2>&1; then echo "fixture: the CLI refuses six.odd.bnr"; exit 1; fi
for x in dupkind critical cutsig badroots extrabad imports meta; do
  if binaric bundle verify "$F/two.$x.bnr" > /dev/null 2>&1; then echo "fixture: the CLI takes two.$x.bnr"; exit 1; fi; done
if [ "$(field "$F/one.pkg.json" bundle_id)" != "$BUN" ]; then echo "fixture: the record does not name its bundle"; exit 1; fi
for x in "msg small.badsig" "msg outmsg.badsig" "record one.badsig.pkg" "record foreign.badsig.pkg"; do
  if "$V" object "${x% *}" "$F/${x#* }.json" > /dev/null 2>&1; then echo "fixture: $x has a good signature"; exit 1; fi; done
printf '{"format":"binaric-canon-allowlist/1","allowed_fps":["%s","%s"]}' "$ED_FP" "$AUTHOR_FP" > allow.json

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=bcanon test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -keyout ca.key -out ca.pem 2> /dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" -keyout leaf.key -out leaf.csr 2> /dev/null
printf 'basicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' > ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out leaf.pem 2> /dev/null
yes "the test certificate verifies" openssl verify -CAfile ca.pem -verify_ip 127.0.0.1 leaf.pem

# One raw request: port, head with escapes, bytes of body to send, [half to close the sending side].
# Prints "status json|other whole|cut soon|late"; json is a well-formed error answer.
cat > raw.py <<'P'
import json, socket, sys, time
port, head, size = int(sys.argv[1]), sys.argv[2].encode().decode("unicode_escape").encode("latin-1"), int(sys.argv[3])
s = socket.create_connection(("127.0.0.1", port), timeout=15)
t = time.monotonic()
try: s.sendall(head + b"x" * size)
except OSError: pass
if len(sys.argv) > 4: s.shutdown(socket.SHUT_WR)
got = b""
try:
    while d := s.recv(65536): got += d
except OSError as e: print("error", e); sys.exit()
took = time.monotonic() - t
h, _, body = got.partition(b"\r\n\r\n")
if not h: print("nothing"); sys.exit()
f = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in h.decode().split("\r\n")[1:])}
try:
    j = json.loads(body); good = list(j) == ["error"] and isinstance(j["error"], str) and j["error"] and f.get("content-type") == "application/json"
except ValueError: good = False
print(h.split(b" ")[1].decode(), "json" if good else "other", "whole" if f.get("content-length") == str(len(body)) else "cut", "soon" if took < 0.9 else "late")
P
# Checks a 201 or 200 answer field by field: body file, kind, id, head file.
cat > answer.py <<'P'
import json, sys
j = json.load(open(sys.argv[1])); h = json.load(open(sys.argv[4]))
want = {"status": j.get("status"), "kind": sys.argv[2], "id": sys.argv[3], "head_seq": h["seq"], "head_sha256": h["head_sha256"]}
if j.get("status") == "accepted": want["log_seq"] = h["total_entries"] - 1
print(j["status"] if j == want and j["status"] in ("accepted", "duplicate") else f"{j} instead of {want}")
P
read -r P1 P2 P3 P4 P5 P6 P7 P8 P9 P10 P11 P12 P13 P14 P15 P16 P17 P18 P19 P20 P21 P22 P23 P24 P25 P26 P27 <<< "$(python3 -c '
import socket
s = [socket.socket() for _ in range(27)]
for x in s: x.bind(("127.0.0.1", 0))
print(*(x.getsockname()[1] for x in s))')"
if [ "${1:-}" = --fixtures ]; then echo "fixtures are fine"; exit; fi
for b in bcanon_ingest bcanon_serve bcanon_relay bcanon_peer bcanon_waiting; do
  [ -x "$DIST/$b" ] || { echo "$DIST/$b is missing: run ./build.sh"; exit 1; }; done

(cd "$ROOT"; q binaric compile test/t_log_any.sexpr --store .binaric -o "$W/log_any")

# ---- helpers for the sections; each runs in its own directory with its own $T, $D, $PORT ---------------------
start() { # log file, words that show it is ready, command
  local log=$1 ready=$2; shift 2; "$@" > "$log" 2>&1 & LAST=$!; echo "$LAST" >> "$W/pids"
  for _ in $(seq 100); do if grep -q "$ready" "$log"; then return; fi; sleep 0.05; done
  bad "start ${1##*/}: $(head -c 300 "$log")"; }
stop() { kill "$1" 2> /dev/null || true; wait "$1" 2> /dev/null || true; }
ingest() { # data dir, key name, arguments
  local dir=$1 key=$2; shift 2
  timeout 60 "$DIST/bcanon_ingest" --fs-root "$dir" --key-slot "relay=file://$K/$key.hex" --binaric-end "$@"; }
newdir() { # data dir, key name
  mkdir -p "$1/in"; cp "$F"/* "$1/in/"; cp "$W/allow.json" "$1/allow.json"; ingest "$1" "$2" --init-empty > /dev/null || bad "init-empty of $1"; }
put() { # data dir, key name, kind, files: offline ingest
  local dir=$1 key=$2 kind=$3 f o; shift 3
  local flag=(); if [ "$kind" = bundle ]; then flag=(--allow-legacy-bundles); fi
  for f in "$@"; do o=$(ingest "$dir" "$key" --kind "$kind" --file "in/$f" "${flag[@]}" 2>&1) || bad "setup: ingest $f: ${o:0:300}"; done; }
relay() { # data dir, key name, port, arguments
  local dir=$1 key=$2 port=$3; shift 3
  start "$T/relay.$port" "listening on port $port" "$DIST/bcanon_relay" --fs-root "$dir" --key-slot "relay=file://$K/$key.hex" --binaric-end \
    --listen "127.0.0.1:$port" --allowlist allow.json "$@"; }
serve() { start "$T/serve.$2" "listening on port $2" "$DIST/bcanon_serve" --fs-root "$1" --binaric-end 127.0.0.1 "$2" 0; }
tree() { (cd "$1" && find v1 relay.bpub.json -type f ! -name .lock ! -path 'v1/peer-state/*' | LC_ALL=C sort | xargs -r sha256sum | sha256sum); }
total_of() { field "$1/v1/log/head.json" total_entries; }
verified() { # name, data dir
  local out; if out=$("$V" verify-tree "$2" --trust "$2/relay.bpub.json" 2>&1); then ok "$1: independent verify"; else bad "$1: ${out:0:300}"; fi; }
http() { : > "$T/b"; : > "$T/h"; curl -sS --path-as-is --max-time 20 -D "$T/h" -o "$T/b" -w '%{http_code}' "$@" 2> "$T/curl" || true; }
hdr() { tr -d '\r' < "$T/h" | awk -v n="$1" 'BEGIN { FS = ": " } tolower($1) == tolower(n) { sub(/^[^:]*: /, ""); print }'; }
post() { # kind, file, curl arguments; no Expect header, which curl adds to large bodies
  local kind=$1 file=$2 type=application/json; shift 2; if [ "$kind" = bundle ]; then type=application/octet-stream; fi
  http -H "Content-Type: $type" -H Expect: --data-binary "@$F/$file" "$@" "http://127.0.0.1:$PORT/v1/submit/$kind"; }
error_body() { python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); assert list(j)==["error"] and j["error"] and isinstance(j["error"],str)' "$T/b"; }
added() { # name, kind, file, id, curl arguments
  local name=$1 kind=$2 file=$3 id=$4 t st; shift 4; t=$(total_of "$D"); st=$(post "$kind" "$file" "$@")
  is "$name" "$st|$(hdr Content-Type)|$(python3 "$W/answer.py" "$T/b" "$kind" "$id" "$D/v1/log/head.json" 2>&1 | tail -n 1)|$(total_of "$D")" "201|application/json|accepted|$((t + 1))"
  if [ "$kind" = bundle ]; then yes "  stored verbatim" cmp "$F/$file" "$D/v1/bundle/$id"; else yes "  stored" test -s "$D/v1/$kind/$id"; fi; }
again() { # name, kind, file, id
  local before st; before=$(tree "$D"); st=$(post "$2" "$3")
  is "$1" "$st|$(hdr Content-Type)|$(python3 "$W/answer.py" "$T/b" "$2" "$4" "$D/v1/log/head.json" 2>&1 | tail -n 1)" "200|application/json|duplicate"
  is "  changes nothing" "$(tree "$D")" "$before"; }
refused() { # name, status (a pattern), kind, file, curl arguments
  local name=$1 want=$2 kind=$3 file=$4 before st; shift 4; before=$(tree "$D"); st=$(post "$kind" "$file" "$@")
  # shellcheck disable=SC2254
  case $st in $want) ;; *) bad "$name: status $st, want $want: $(head -c 200 "$T/b")"; return;; esac
  if [ "$(hdr Content-Type)" != application/json ] || ! error_body 2> /dev/null; then bad "$name: $st without a JSON error: $(head -c 200 "$T/b")"
  else is "$name" "$(tree "$D")" "$before"; fi; }
says() { is "  error" "$(field "$T/b" error 2>&1)" "$1"; }
raw() { python3 "$W/raw.py" "$PORT" "$@"; }
marker() { od -An -v -tx1 "$D/v1/expected-bundle/$1" | tr -d ' \n'; } # in hex, to see every byte
line() { printf '%s %s\n' "$1" "$(field "$F/$2" bundle_file_blake3)" | od -An -v -tx1 | tr -d ' \n'; } # fingerprint, record

# ---- submission and takedown --------------------------------------------------------------------------------
cli() { timeout 60 binaric canon submit --relay "http://127.0.0.1:$PORT" --trust "$D/relay.bpub.json" "$@"; }

section_submit() {
  local x name before; D=$T/data; PORT=$P1; newdir "$D" relay; relay "$D" relay "$PORT" --rate-limit-per-min 1000000; serve "$D" "$P2"
  refused "a bundle before its record" 403 bundle one.bnr
  # Once an item is in the log, a copy with a bad signature is a duplicate: that check comes first.
  refused "message with a bad signature" 400 msg small.badsig.json
  refused "record with a bad signature" 400 record one.badsig.pkg.json
  added "record" record one.pkg.json "$REC"
  again "record in the log, sent with a bad signature" record one.badsig.pkg.json "$REC"
  is "the marker of its bundle names the author" "$(marker "$BUN")" "$(line "$AUTHOR_FP" one.pkg.json)"
  again "record again" record one.pkg.json "$REC"
  again "record of exactly 256 KiB" record max_record.json "$REC"
  added "bundle" bundle one.bnr "$BUN"; again "bundle again" bundle one.bnr "$BUN"
  added "retract" msg retract.json "$RETRACT"; again "retract again" msg retract.json "$RETRACT"
  added "advisory" msg advisory.json "$ADV"; added "runtime_advisory" msg runtime.json "$RUNTIME"
  added "advisory of 400 KB" msg big_advisory.json "$(id msg big_advisory.json)"
  again "retract of exactly 64 KiB" msg max_retract.json "$RETRACT"
  again "advisory of exactly 1 MiB" msg max_advisory.json "$ADV"
  again "runtime_advisory of exactly 1 MiB" msg max_runtime.json "$RUNTIME"
  verified "after the first submissions" "$D"

  refused "record over 256 KiB" 413 record over_record.json
  refused "advisory over 1 MiB" 413 msg over_advisory.json
  refused "bundle over 4 MiB" 413 bundle over.bnr
  refused "retract over 64 KiB" 413 msg over_retract.json
  refused "advisory_response over 64 KiB" 413 msg over_response.json
  refused "retract with a 200 KB payload" 413 msg big_retract.json
  refused "orphan bundle" 403 bundle orphan.bnr
  refused "message with another payload" 400 msg msg_payload.json
  refused "message of an unknown signer" 403 msg outmsg.json
  refused "record of an unknown author" 403 record foreign.pkg.json
  refused "unknown signer and bad signature: allowlist first" 403 msg outmsg.badsig.json
  refused "unknown author and bad signature: allowlist first" 403 record foreign.badsig.pkg.json
  refused "sealed message" 400 msg sealed.json; refused "sealed format in a plain envelope" 400 msg msg_sealed.json
  for x in gossip note review vouch mute_list; do refused "unknown message kind: $x" 400 msg "$x.json"; says "unknown message kind (advisory, runtime_advisory, advisory_response, retract)"; done
  # A payload that breaks its form. The form comes before the allowlist and the signature, and ingest says the same.
  while IFS='|' read -r x name; do
    refused "form: $x" 422 msg "$x.json"; says "$name"; is "  status line" "$(head -n 1 "$T/h" | tr -d '\r')" "HTTP/1.1 422 Unprocessable Content"
    is "  ingest says the same" "$(ingest "$D" relay --kind msg --file "in/$x.json" 2>&1)" "bcanon_ingest: $name"; done <<R
text_advisory|advisory: payload is not valid JSON
png_advisory|advisory: payload is not valid JSON
form_advisory|advisory: title must be 1 to 256 bytes of text
form_runtime|runtime_advisory: affected_before must be a release such as 0.1+45
form_response|advisory_response: status must be acknowledged or disputed
form_retract|retract: severity must be bug, security or critical
form_outmsg|retract: severity must be bug, security or critical
form_retract.badsig|retract: severity must be bug, security or critical
R
  no "canon submit of a broken form" cli --msg "$F/form_retract.json"
  refused "garbage as a message" 400 msg garbage.json; refused "garbage as a record" 400 record garbage.json
  refused "garbage as a bundle" 400 bundle garbage.json
  refused "a record as a message" 400 msg one.pkg.json; refused "a message as a record" 400 record small.json
  refused "Ed25519 message, though allowlisted" 403 msg edmsg.json
  refused "Ed25519 record, though allowlisted" 403 record ed.pkg.json
  # The id of a bundle covers only its roots, so what else is in it must not come from a stranger.
  added "second record" record two.pkg.json "$REC2"
  refused "its bundle without a signature" 400 bundle two.unsigned.bnr
  refused "its bundle signed by a stranger" 403 bundle two.foreign.bnr
  refused "its bundle with a broken signature" 400 bundle two.broken.bnr
  refused "its bundle with a damaged object" 400 bundle two.damaged.bnr
  added "its real bundle" bundle two.bnr "$BUN2"

  local h want head size; before=$(tree "$D"); h='HTTP/1.1\r\nHost: x\r\n'
  while IFS='|' read -r want name head size; do is "$name" "$(raw "$head" "$size")" "$want json whole soon"; done <<R
413|record too large, no body sent|POST /v1/submit/record ${h}Content-Length: 262145\r\n\r\n|0
413|message too large, no body sent|POST /v1/submit/msg ${h}Content-Length: 1048577\r\n\r\n|0
413|bundle too large, no body sent|POST /v1/submit/bundle ${h}Content-Length: 4194305\r\n\r\n|0
413|bundle too large, body half sent|POST /v1/submit/bundle ${h}Content-Length: 9000000\r\n\r\n|300000
411|no Content-Length|POST /v1/submit/msg ${h}\r\n|0
411|chunked|POST /v1/submit/msg ${h}Transfer-Encoding: chunked\r\n\r\n|0
411|chunked with a Content-Length|POST /v1/submit/msg ${h}Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n|5
400|negative length|POST /v1/submit/msg ${h}Content-Length: -1\r\n\r\n|0
400|length in letters|POST /v1/submit/msg ${h}Content-Length: abc\r\n\r\n|0
400|length with a sign|POST /v1/submit/msg ${h}Content-Length: +5\r\n\r\n|5
400|length with a tail|POST /v1/submit/msg ${h}Content-Length: 5x\r\n\r\n|5
400|two different lengths|POST /v1/submit/msg ${h}Content-Length: 5\r\nContent-Length: 6\r\n\r\n|5
404|unknown subpath|POST /v1/submit/note ${h}Content-Length: 5\r\n\r\n|5
404|no subpath|POST /v1/submit/ ${h}Content-Length: 5\r\n\r\n|5
404|unknown subpath comes before its length|POST /v1/submit/note ${h}\r\n|0
405|GET of a submit path|GET /v1/submit/msg ${h}\r\n|0
405|PUT to a submit path|PUT /v1/submit/msg ${h}Content-Length: 5\r\n\r\n|5
405|DELETE comes before its length|DELETE /v1/submit/record ${h}\r\n|0
R
  name=$(raw "POST /v1/submit/msg ${h}Content-Length: 99999999999999999999999\r\n\r\n" 0)
  case $name in "400 json whole soon" | "413 json whole soon") ok "a length beyond 64 bits";; *) bad "a length beyond 64 bits: $name";; esac
  is "HEAD of a submit path" "$(http -I "http://127.0.0.1:$PORT/v1/submit/msg")" 405
  raw "POST /v1/submit/msg ${h}Content-Length: 1000\r\n\r\n" 10 half > /dev/null
  is "POST to a read path" "$(http --data x "http://127.0.0.1:$PORT/v1/log/head")" 405
  is "none of this changed the relay" "$(tree "$D")" "$before"
  is "a client that sends Expect: 100-continue" "$(http -H 'Content-Type: application/json' -H 'Expect: 100-continue' --data-binary "@$F/small.json" "http://127.0.0.1:$PORT/v1/submit/msg")" 201
  if [ "$(tr -d '\r' < "$T/h" | grep -c '^HTTP/')" -gt 2 ]; then bad "  too many answers"; fi

  # A change of the allowlist counts without a restart. A broken one must let nobody in.
  printf '{"format":"binaric-canon-allowlist/1","allowed_fps":[]}' > "$D/allow.json"; refused "an author taken off the allowlist" 403 msg n1.json
  echo '{' > "$D/allow.json"; refused "a broken allowlist" '[45]0[03]' msg n1.json
  cp "$W/allow.json" "$D/allow.json"; added "an author put back" msg n1.json "$(id msg n1.json)"

  local url st path file
  for PORT in "$P1" "$P2"; do
    url=http://127.0.0.1:$PORT; name=relay; if [ "$PORT" = "$P2" ]; then name=serve; fi
    while read -r path file; do st=$(http "$url$path"); is "$name: GET ${path:0:24}" "$st|$(cmp "$T/b" "$D/$file" 2>&1)" "200|"; done <<R
/v1/log/head v1/log/head.json
/v1/log/000000.jsonl v1/log/000000.jsonl
/v1/record/$REC v1/record/$REC
/v1/msg/$RETRACT v1/msg/$RETRACT
/v1/bundle/$BUN v1/bundle/$BUN
R
    st=$(http "$url/v1/msg/$RETRACT"); is "$name: ETag" "$(hdr ETag)|$(hdr Cache-Control)" "\"$RETRACT\"|public, max-age=31536000, immutable"
    is "$name: If-None-Match" "$(http -H "If-None-Match: \"$RETRACT\"" "$url/v1/msg/$RETRACT")" 304
    is "$name: HEAD of an object" "$(http -I "$url/v1/record/$REC")" 200
    is "$name: a missing object" "$(http "$url/v1/msg/$(printf '%064d' 0)")" 404
    for path in /v1/.lock "/v1/expected-bundle/$BUN" "/v1/takedown/msg/$RETRACT.json" /allow.json /v1/peer-state/; do
      is "$name: $(cut -c 1-24 <<< "$path") is private" "$(http "$url$path")" 404; done
    yes "$name: independent verify over HTTP" "$V" verify-url "$url" --trust "$D/relay.bpub.json"
  done
  PORT=$P1
  yes "binaric canon sync --relay" timeout 60 binaric canon sync --relay "http://127.0.0.1:$PORT" --trust "$D/relay.bpub.json" --cache "$T/cache"
  yes "canon submit --msg" cli --msg "$F/n2.json"; yes "canon submit --msg again" cli --msg "$F/n2.json"
  yes "canon submit --record --bundle" cli --record "$F/one.pkg.json" --bundle "$F/one.bnr"
  no "canon submit of an unknown signer" cli --msg "$F/outmsg.json"

  # Takedown, while both servers run.
  not_taken() { local n=$1 b c=0; shift; b=$(tree "$D"); ingest "$D" relay --takedown "$@" > "$T/o" 2> "$T/e" || c=$?
    if [ "$c" = 0 ] || [ "$c" = 124 ] || [ ! -s "$T/e" ]; then bad "refuse takedown: $n: exit $c"; else is "refuse takedown: $n" "$(tree "$D")" "$b"; fi; }
  not_taken "an unknown id" --kind msg --id "$(printf '%064d' 7)" --reason spam
  not_taken "an id of another kind" --kind record --id "$RETRACT" --reason spam
  not_taken "an empty reason" --kind msg --id "$RETRACT" --reason ""
  not_taken "no reason" --kind msg --id "$RETRACT"
  not_taken "a reason of 513 bytes" --kind msg --id "$RETRACT" --reason "$(printf 'x%.0s' $(seq 513))"
  not_taken "a reason with a line break" --kind msg --id "$RETRACT" --reason $'a\nb'
  not_taken "a reason with DEL" --kind msg --id "$RETRACT" --reason $'a\x7fb'
  not_taken "a reason that is not UTF-8" --kind msg --id "$RETRACT" --reason $'a\xffb'
  not_taken "an id in capitals" --kind msg --id "$(tr a-f A-F <<< "$RETRACT")" --reason spam
  not_taken "a short id" --kind msg --id "${RETRACT:1}" --reason spam
  not_taken "an unknown kind" --kind gossip --id "$RETRACT" --reason spam
  not_taken "no id" --kind msg --reason spam
  local log receipt kind id reason n=0 sha; log=$(cat "$D"/v1/log/* | sha256sum)
  take() { # kind, id, reason, file
    kind=$1 id=$2 reason=$3 file=$4 n=$((n + 1)) receipt=$D/v1/takedown/$1/$2.json
    if ! ingest "$D" relay --takedown --kind "$kind" --id "$id" --reason "$reason" > "$T/o" 2>&1; then bad "takedown of a $kind: $(head -c 300 "$T/o")"; return; fi
    sha=$("$V" takedown "$receipt" --trust "$D/relay.bpub.json" "$kind" "$id" 2>&1) || { bad "receipt of a $kind: $sha"; return; }
    ok "takedown of a $kind: independent verify of its receipt"
    is "  its reason" "$(field "$receipt" reason)" "$reason"
    no "  the object is gone" test -e "$D/v1/$kind/$id"
    is "  the log is untouched" "$(cat "$D"/v1/log/* | sha256sum)" "$log"
    for PORT in "$P1" "$P2"; do
      url=http://127.0.0.1:$PORT/v1/$kind/$id; st=$(http "$url")
      is "  GET on port $((PORT == P1 ? 1 : 2))" "$st|$(hdr Content-Type)|$(hdr Cache-Control)|$(hdr ETag)|$(cmp "$T/b" "$receipt" 2>&1)" \
        "410|application/json|public, max-age=31536000, immutable|\"$sha\"|"
      st=$(http -I "$url"); is "  HEAD" "$st|$(hdr ETag)|$(hdr Content-Length)" "410|\"$sha\"|$(stat -c %s "$receipt")"
      is "  If-None-Match with the object's tag is no 304" "$(http -H "If-None-Match: \"$id\"" "$url")" 410
    done
    PORT=$P1; before=$(tree "$D"); st=$(post "$kind" "$file"); is "  POST of it" "$st|$(hdr Content-Type)|$(cmp "$T/b" "$receipt" 2>&1)" "410|application/json|"
    no "  ingest of it" ingest "$D" relay --kind "$kind" --file "in/$file"
    ingest "$D" relay --takedown --kind "$kind" --id "$id" --reason "another reason" > /dev/null 2>&1 || true
    is "  none of it changes anything, nor does a second takedown" "$(tree "$D")" "$before"; }
  take msg "$RETRACT" 'spam "quoted" \ and é' retract.json
  take record "$REC" "$(printf 'x%.0s' $(seq 512))" one.pkg.json
  take bundle "$BUN" x one.bnr
  is "takedown is checked before the signature" "$(post record one.badsig.pkg.json)" 410
  verified "after $n takedowns" "$D"
  yes "independent verify over HTTP" "$V" verify-url "http://127.0.0.1:$P1" --trust "$D/relay.bpub.json"
  added "the relay goes on" msg n3.json "$(id msg n3.json)"; verified "after that" "$D"
}

section_bundle() {
  D=$T/data; newdir "$D" relay
  printf '{"format":"binaric-canon-allowlist/1","allowed_fps":["%s","%s"]}' "$AUTHOR_FP" "$OUT_FP" > "$D/allow.json"
  relay "$D" relay "$P16" --rate-limit-per-min 1000000 --allow-legacy-bundles
  relay "$D" relay "$P15" --rate-limit-per-min 1000000; PORT=$P15
  local x before mark first; mark=$D/v1/expected-bundle/$BUN2
  for x in garbage.json two.dupkind.bnr two.critical.bnr; do refused "no container, found before the record is looked for: $x" 400 bundle "$x"; done
  added "record" record two.pkg.json "$REC2"; first=$(line "$AUTHOR_FP" two.pkg.json); is "  its marker" "$(marker "$BUN2")" "$first"
  for PORT in "$P15" "$P16"; do # a file hash counts with either policy
    refused "signed by another author on the allowlist" 403 bundle two.foreign.bnr
    for x in unsigned nosigs cutsig broken extrabad damaged dupkind critical manysigs imports meta sidecar; do refused "bundle: $x" 400 bundle "two.$x.bnr"
      case $x in
        manysigs) yes "  because of their number" grep -q "more than 16" "$T/b";;
        imports | meta | sidecar) yes "  because of its hash" grep -q bundle_file_blake3 "$T/b";; esac; done
    refused "other roots are another bundle" 403 bundle two.badroots.bnr
  done
  PORT=$P15; before=$(tree "$D")
  for x in foreign unsigned nosigs cutsig broken extrabad damaged dupkind critical badroots manysigs imports meta sidecar; do
    no "ingest refuses: $x" ingest "$D" relay --kind bundle --file "in/two.$x.bnr"; done
  is "  nothing changed" "$(tree "$D")" "$before"

  cp "$mark" "$T/mark"
  for x in "$AUTHOR_FP" "$(tr a-f A-F < "$mark")"$'\n' "x$(cat "$mark")"$'\n'; do
    printf '%s' "$x" > "$mark"; refused "a damaged marker lets nobody in" 500 bundle two.bnr; before=$(tree "$D")
    no "  nor does ingest" ingest "$D" relay --kind bundle --file in/two.bnr
    no "  and no record replaces it" ingest "$D" relay --kind record --file in/two.pkg.json; is "  it stays" "$(tree "$D")" "$before"; done
  rm "$mark"; yes "  without it the record makes a new one" ingest "$D" relay --kind record --file in/two.pkg.json; is "  the same" "$(marker "$BUN2")" "$first"
  python3 -c 'for i in range(64): print(f"{i:064x}", f"{i:064x}")' > "$mark"; before=$(tree "$D")
  ingest "$D" relay --kind record --file in/two.pkg.json > "$T/o" 2>&1; is "a full marker: ingest" "$? $(grep -c "warning: 64 records" "$T/o")" "0 1"
  is "  no line is dropped" "$(tree "$D")" "$before"; cp "$T/mark" "$mark"

  added "the same bundle in a record of another author" record two_out.pkg.json "$(id record two_out.pkg.json)"
  is "  both are in the marker" "$(marker "$BUN2")" "$first$(line "$OUT_FP" two_out.pkg.json)"
  yes "  a record again" ingest "$D" relay --kind record --file in/two.pkg.json; is "  adds no line" "$(marker "$BUN2")" "$first$(line "$OUT_FP" two_out.pkg.json)"
  cp -r "$D" "$T/copy"; yes "  the first author's file is let in" ingest "$T/copy" relay --kind bundle --file in/two.bnr
  refused "  an altered one is not" 400 bundle two.sidecar.bnr
  added "  the second author's too" bundle two.foreign.bnr "$BUN2"; again "  and then the first is a duplicate" bundle two.bnr "$BUN2"

  for x in upper short long other empty null removed; do refused "bundle_file_blake3: $x" 400 record "seven.$x.pkg.json"; done
  added "a record without bundle_file_blake3" record legacy.seven.pkg.json "$(id record legacy.seven.pkg.json)"
  x=$(field "$F/seven.pkg.json" bundle_id); is "  its marker has the author alone" "$(cat "$D/v1/expected-bundle/$x"; echo .)" "$AUTHOR_FP"$'\n.'
  refused "  its bundle is refused" 403 bundle seven.bnr; yes "  and the answer says why" grep -q allow-legacy-bundles "$T/b"
  no "  also by ingest" ingest "$D" relay --kind bundle --file in/seven.bnr
  rm -r "$T/copy"; cp -r "$D" "$T/copy"; yes "  ingest --allow-legacy-bundles" ingest "$T/copy" relay --kind bundle --file in/seven.bnr --allow-legacy-bundles
  PORT=$P16
  added "  --allow-legacy-bundles" bundle seven.bnr "$x"
  yes "  canon submit of both" cli --record "$F/legacy.seven.pkg.json" --bundle "$F/seven.bnr"
  PORT=$P15

  added "record" record six.pkg.json "$(id record six.pkg.json)"
  added "unsorted table, 16 signatures, an unknown algorithm" bundle six.odd.bnr "$(field "$F/six.pkg.json" bundle_id)"
  no "ingest of a bundle without a record" ingest "$D" relay --kind bundle --file in/orphan.bnr
  no "  nor without a signature" ingest "$D" relay --kind bundle --file in/orphan.unsigned.bnr --allow-legacy-bundles
  yes "  only with --allow-legacy-bundles" ingest "$D" relay --kind bundle --file in/orphan.bnr --allow-legacy-bundles
  is "log" "$(total_of "$D")" 8; verified "after all that" "$D"

  # A second file of a stored bundle. Until the first is stored either may still come.
  local again; again=$(id record one_again.pkg.json); before=$T/second
  added "one" record one.pkg.json "$REC"; cp -r "$D" "$before"
  yes "a second file before the first is stored: ingest takes its record" ingest "$before" relay --kind record --file in/one_again.pkg.json
  yes "  and the file" ingest "$before" relay --kind bundle --file in/one.again.bnr
  yes "  the earlier record again is no error" ingest "$before" relay --kind record --file in/one.pkg.json
  added "  its bundle" bundle one.bnr "$BUN"
  refused "a record for a second file of a stored bundle" 409 record one_again.pkg.json; yes "  the answer says why" grep -q "another file of this bundle" "$T/b"
  no "  canon submit" cli --record "$F/one_again.pkg.json" --bundle "$F/one.again.bnr"
  no "  ingest" ingest "$D" relay --kind record --file in/one_again.pkg.json; is "  nothing is logged" "$(total_of "$D")" 10
  added "a new record for the same file" record one_same.pkg.json "$(id record one_same.pkg.json)"
  added "another author's record for another file" record one_out.pkg.json "$(id record one_out.pkg.json)"
  rm "$D/v1/bundle/$BUN"; added "the stored file is lost, so the other may replace it" record one_again.pkg.json "$again"
  is "  which it does" "$(post bundle one.again.bnr) $(cmp "$F/one.again.bnr" "$D/v1/bundle/$BUN" && echo same)" "200 same"
  again "  the record again is a duplicate" record one_again.pkg.json "$again"; verified "after that" "$D"
}

section_ed25519() {
  D=$T/data; newdir "$D" relay; relay "$D" relay "$P18"; relay "$D" relay "$P3" --allow-ed25519 --max-bundle-bytes 5000000; PORT=$P3
  refused "Ed25519 message with a bad signature" 400 msg edmsg.badsig.json
  refused "Ed25519 record with a bad signature" 400 record ed.badsig.pkg.json
  for x in "msg edmsg.json" "record ed.pkg.json"; do is "Ed25519 ${x% *}" "$(post "${x% *}" "${x#* }")" 201; done
  PORT=$P18; refused "Ed25519 bundle without --allow-ed25519" 403 bundle edone.bnr; no "  also by ingest" ingest "$D" relay --kind bundle --file in/edone.bnr
  PORT=$P3; refused "Ed25519 bundle, altered" 400 bundle edone.sidecar.bnr
  cp -r "$D" "$T/copy"; yes "  ingest --allow-ed25519" ingest "$T/copy" relay --kind bundle --file in/edone.bnr --allow-ed25519
  added "Ed25519 bundle" bundle edone.bnr "$(field "$F/ed.pkg.json" bundle_id)"
  is "all three are logged" "$(total_of "$D")" 3
  rm -r "$T/copy"; newdir "$T/copy" relay
  for x in "msg edmsg" "record ed.pkg"; do no "ingest: Ed25519 ${x% *}" ingest "$T/copy" relay --kind "${x% *}" --file "in/${x#* }.json"
    yes "  with --allow-ed25519" ingest "$T/copy" relay --kind "${x% *}" --file "in/${x#* }.json" --allow-ed25519; done
  is "ML-DSA-87 still works" "$(post msg small.json)" 201
  refused "--max-bundle-bytes raises the limit" 400 bundle over.bnr
}

# ---- rollover and concurrency -------------------------------------------------------------------------------
section_rollover() {
  D=$T/data; PORT=$P4; newdir "$D" relay; relay "$D" relay "$PORT" --rate-limit-per-min 1000000
  send() { curl -sS --max-time 60 -o /dev/null -w '%{http_code}\n' -H Expect: -H 'Content-Type: application/json' --data-binary "@$F/n$1.json" "http://127.0.0.1:$PORT/v1/submit/msg"; }
  export -f send; export F PORT
  is "100 messages from 10 clients" "$(seq 100 | xargs -P 10 -I{} bash -c 'send {}' | sort | uniq -c | xargs)" "100 201"
  verified "100 entries" "$D"
  is "chunk 0 is full and alone" "$(cd "$D/v1/log" && echo *.jsonl) $(wc -l < "$D/v1/log/000000.jsonl")" "000000.jsonl 101"
  local sealed pids=() i code=0 codes; sealed=$(sha256sum < "$D/v1/log/000000.jsonl" | cut -d' ' -f1)
  seq 101 124 | xargs -P 12 -I{} bash -c 'send {}' > "$T/codes" & pids+=($!)
  for i in 125 126 127 128 129 130; do ingest "$D" relay --kind msg --file "in/n$i.json" > /dev/null 2>&1 & pids+=($!); done
  for i in "${pids[@]}"; do wait "$i" || code=$?; done
  is "24 messages from 12 clients during six ingests" "$(sort "$T/codes" | uniq -c | xargs) $code $(total_of "$D")" "24 201 0 130"
  verified "after that" "$D"
  codes=$(seq 8 | xargs -P 8 -I{} bash -c 'send 131' | sort | uniq -c | xargs)
  is "the same message eight times at once" "$codes $(total_of "$D")" "7 200 1 201 131"
  is "000000.jsonl did not change" "$(sha256sum < "$D/v1/log/000000.jsonl" | cut -d' ' -f1)" "$sealed"
  is "chunk 1 links to it" "$(head -n 1 "$D/v1/log/000001.jsonl")" "{\"format\":\"binaric-canon-chunk-header/1\",\"chunk_index\":1,\"prev_chunk_sha256\":\"$sealed\"}"
  is "an item of the sealed chunk again" "$(send 1) $(total_of "$D")" "200 131"
  # A crash between the object and the log: the object is there, but no entry. It must not be lost.
  "$V" object msg "$F/n132.json" > "$T/id"
  python3 - "$F/n132.json" "$D/v1/msg/$(cat "$T/id")" <<'P'
import json, sys
open(sys.argv[2], "w").write(json.dumps(json.load(open(sys.argv[1])), separators=(",", ":")))
P
  is "an object without a log entry is logged" "$(send 132) $(total_of "$D")" "201 132"; verified "at the end" "$D"
}

# ---- rate limits --------------------------------------------------------------------------------------------
section_rate() {
  D=$T/data; PORT=$P5; newdir "$D" relay; relay "$D" relay "$PORT" --rate-limit-per-min 5
  local i codes="" wait t; from() { local ip=$1; shift; post "$@" -H "X-Forwarded-For: $ip"; }
  times() { local n=$1 i; shift; for i in $(seq "$n"); do "$@"; echo; done | sort | uniq -c | xargs; }
  t=$SECONDS
  is "five requests of one client" "$(times 5 post msg garbage.json)" "5 400"
  refused "the sixth" 429 msg garbage.json
  wait=$(hdr Retry-After); if [[ $wait =~ ^[0-9]+$ ]] && [ "$wait" -ge 1 ] && [ "$wait" -le 60 ]; then ok "  Retry-After"; else bad "  Retry-After: '$wait'"; fi
  refused "a good message is refused too" 429 msg small.json
  is "reading is not limited" "$(times 10 http "http://127.0.0.1:$PORT/v1/log/head")" "10 200"
  is "a size over the cap is found first" "$(post record over_record.json)" 413
  is "another client behind the proxy" "$(from 192.0.2.1 msg garbage.json)" 400
  for i in 1 2 3 4 5; do codes+="$(from "198.51.100.$i, 192.0.2.2" msg garbage.json) "; done
  is "only the last X-Forwarded-For entry counts" "$codes$(from "198.51.100.9, 192.0.2.2" msg garbage.json)" "400 400 400 400 400 429"
  is "requests refused for their size are not counted" "$(times 8 from 192.0.2.3 record over_record.json) $(from 192.0.2.3 msg garbage.json)" "8 413 400"
  codes=; for i in $(seq 8); do codes+="$(from "203.0.113.$i" msg small.badsig.json) "; done
  is "forged messages do not use up the author's budget" "$codes" "400 400 400 400 400 400 400 400 "
  codes=; for i in 1 2 3 4 5; do codes+="$(from "203.0.113.2$i" msg "n$i.json") "; done
  is "five messages of an author from five clients" "$codes" "201 201 201 201 201 "
  refused "the sixth of this author from a sixth client" 429 msg n6.json -H "X-Forwarded-For: 203.0.113.30"
  yes "  Retry-After" test "$(hdr Retry-After)" -ge 1
  if [ $((SECONDS - t)) -gt 45 ]; then bad "too slow to test the limits in one window"; fi
  sleep "$((wait + 1 > SECONDS - t ? wait + 1 - (SECONDS - t) : 0))"; sleep 1
  is "after Retry-After, the same client and author" "$(post msg n6.json)" 201
  is "nothing refused was logged" "$(total_of "$D")" 6; verified "at the end" "$D"
}

# ---- peering ------------------------------------------------------------------------------------------------
peer() { # data dir, arguments; BEFORE: host options
  local dir=$1; shift
  # shellcheck disable=SC2086
  timeout 60 "$DIST/bcanon_peer" --fs-root "$dir" --key-slot "relay=file://$K/other.hex" ${BEFORE:-} --binaric-end --peers peers.json --allowlist allow.json "$@"; }
peers() { # data dir, url, [entries per sync], [public key file]
  printf '{"format":"binaric-canon-peers/1","max_new_entries_per_sync":%s,"peers":[{"url":"%s","pubkey_hex":"%s"}]}' "${3:-500}" "$2" \
    "$(field "${4:-$A/relay.bpub.json}" pubkey_hex)" > "$1/peers.json"; }
once() { # name, exit status, data dir
  local c=0; peer "$3" --once > "$T/o" 2>&1 || c=$?; if [ "$c" = "$2" ]; then ok "$1"; else bad "$1: exit $c, want $2: $(tail -c 400 "$T/o")"; fi; }
state() { field "$(echo "$1"/v1/peer-state/*.json)" "$2"; }
has() { # name, data dir, paths
  local n=$1 d=$2 p; shift 2; for p in "$@"; do if [ ! -f "$d/v1/$p" ]; then bad "$n: no ${p:0:20}"; return; fi; done; ok "$n"; }
lacks() { local n=$1 d=$2 p; shift 2; for p in "$@"; do if [ -e "$d/v1/$p" ]; then bad "$n: there is ${p:0:20}"; return; fi; done; ok "$n"; }

section_peer() {
  A=$T/a; newdir "$A" relay
  put "$A" relay bundle one.bnr; put "$A" relay record one.pkg.json two.pkg.json; put "$A" relay bundle two.bnr # one.bnr comes before its record
  put "$A" relay record foreign.pkg.json; put "$A" relay bundle foreign.bnr orphan.bnr
  put "$A" relay msg retract.json outmsg.json advisory.json runtime.json
  serve "$A" "$P6"; start "$T/tls" listening python3 "$ROOT/tests/tls_proxy.py" "$P7" "$P6" "$W/leaf.pem" "$W/leaf.key"
  local own=("record/$REC" "record/$REC2" "bundle/$BUN" "bundle/$BUN2" "msg/$RETRACT" "msg/$ADV" "msg/$RUNTIME") before x i n
  local strange=("record/$OUTREC" "bundle/$OUTBUN" "msg/$OUTMSG" "bundle/$(id bundle orphan.bnr)")

  B=$T/http; newdir "$B" other; peers "$B" "http://127.0.0.1:$P6"; once "pull over http" 0 "$B"
  has "  everything of allowlisted authors" "$B" "${own[@]}"; lacks "  nothing of others" "$B" "${strange[@]}"
  is "  log" "$(total_of "$B")" 7; verified "  after it" "$B"
  for x in "${own[@]}"; do if ! cmp -s "$A/v1/$x" "$B/v1/$x"; then bad "  $x differs from the peer's"; fi; done
  is "  state" "$(state "$B" last_seq) $(state "$B" last_head_sha256) $(state "$B" consecutive_errors) $(state "$B" cooldown_until_unix) '$(state "$B" hard_trip_reason)'" \
    "$(field "$A/v1/log/head.json" seq) $(field "$A/v1/log/head.json" head_sha256) 0 0 ''"
  before=$(tree "$B"); once "pull again" 0 "$B"; is "  changes nothing" "$(tree "$B")" "$before"

  B=$T/localhost; newdir "$B" other; peers "$B" "http://localhost:$P6/"; once "http://localhost/" 0 "$B"; is "  log" "$(total_of "$B")" 7
  B=$T/https; newdir "$B" other; peers "$B" "https://127.0.0.1:$P7"
  before=$(tree "$B"); once "pull over https from an unknown CA" 1 "$B"; is "  changes nothing" "$(tree "$B")" "$before"
  BEFORE="--tls-ca $W/ca.pem" once "pull over https with --tls-ca" 0 "$B"; has "  everything is there" "$B" "${own[@]}"; verified "  after it" "$B"
  peers "$B" "https://localhost:$P7"; BEFORE="--tls-ca $W/ca.pem" once "https by name" 0 "$B"

  B=$T/burst; newdir "$B" other; peers "$B" "http://127.0.0.1:$P6" 2; once "at most two entries per pull" 0 "$B"
  n=$(total_of "$B"); if [ "$n" -le 3 ]; then ok "  log after one: $n"; else bad "  log after one pull: $n"; fi
  for i in $(seq 8); do peer "$B" --once > "$T/o" 2>&1 || bad "  pull $i: $(tail -c 300 "$T/o")"; done
  has "  all after some pulls" "$B" "${own[@]}"; is "  log" "$(total_of "$B")" 7; verified "  after them" "$B"

  # A taken down object upstream: never a reason to delete ours, and no error for one we never had.
  B=$T/http; ingest "$A" relay --takedown --kind msg --id "$RETRACT" --reason "suppressed" > /dev/null || bad "takedown upstream"
  put "$A" relay msg n1.json; once "pull after an upstream takedown" 0 "$B"; has "  our object stays, and new ones come" "$B" "msg/$RETRACT" "msg/$(id msg n1.json)"
  lacks "  no receipt of our own" "$B" "takedown/msg/$RETRACT.json"
  B=$T/late; newdir "$B" other; peers "$B" "http://127.0.0.1:$P6"; once "first pull with a receipt in the log" 0 "$B"
  lacks "  it is skipped" "$B" "msg/$RETRACT" "takedown/msg/$RETRACT.json"; is "  log" "$(total_of "$B")" 7
  # Our own takedown holds against the peer, even when everything is pulled again.
  B=$T/http; ingest "$B" other --takedown --kind msg --id "$ADV" --reason "local policy" > /dev/null || bad "takedown here"
  rm "$B"/v1/peer-state/*.json; before=$(tree "$B"); once "pull everything again" 0 "$B"; is "  what we took down stays down" "$(tree "$B")" "$before"; verified "  after it" "$B"

  # An object whose signature was changed upstream, and one that is missing for now.
  cp -r "$A" "$T/bad"; A=$T/bad; python3 - "$A/v1/msg/$RUNTIME" <<'P'
import sys
t = open(sys.argv[1]).read(); k = t.index('"sig_hex":"') + 100
open(sys.argv[1], "w").write(t[:k] + ("0" if t[k] != "0" else "1") + t[k + 1:])
P
  mv "$A/v1/msg/$ADV" "$T/held"; serve "$A" "$P8"; B=$T/picky; newdir "$B" other; peers "$B" "http://127.0.0.1:$P8"; peer "$B" --once > "$T/o" 2>&1 || true
  lacks "a changed or missing object is not taken" "$B" "msg/$RUNTIME" "msg/$ADV"; has "  the rest is" "$B" "record/$REC" "msg/$(id msg n1.json)"; verified "  after it" "$B"
  mv "$T/held" "$A/v1/msg/$ADV"; peer "$B" --once > "$T/o" 2>&1 || true; has "  the missing one comes once it is there" "$B" "msg/$ADV"

  # Bundles of old records and Ed25519 authors only where that is allowed.
  A=$T/old; newdir "$A" relay; serve "$A" "$P17"; x=bundle/$(field "$F/seven.pkg.json" bundle_id); n=bundle/$(field "$F/ed.pkg.json" bundle_id)
  put "$A" relay record legacy.seven.pkg.json; put "$A" relay bundle seven.bnr
  for i in "record ed.pkg.json" "bundle edone.bnr"; do ingest "$A" relay --kind "${i% *}" --file "in/${i#* }" --allow-ed25519 > /dev/null || bad "setup: $i"; done
  B=$T/strict; newdir "$B" other; peers "$B" "http://127.0.0.1:$P17"; once "pull of old and Ed25519 bundles" 0 "$B"
  lacks "  neither comes" "$B" "$x" "$n"; is "  log" "$(total_of "$B")" 1
  B=$T/lax; newdir "$B" other; peers "$B" "http://127.0.0.1:$P17"; yes "  --allow-legacy-bundles" peer "$B" --once --allow-legacy-bundles; has "  the old one comes" "$B" "$x"; lacks "  the other does not" "$B" "$n"
  B=$T/lax2; newdir "$B" other; peers "$B" "http://127.0.0.1:$P17"; yes "  --allow-ed25519" peer "$B" --once --allow-ed25519; has "  the other comes" "$B" "$n"; lacks "  the old one does not" "$B" "$x"
  # The author's file with something added: the signature holds, the hash does not.
  A=$T/bad; cp "$F/two.sidecar.bnr" "$A/v1/bundle/$BUN2"
  B=$T/altered; newdir "$B" other; peers "$B" "http://127.0.0.1:$P8"; peer "$B" --once > "$T/o" 2>&1 || true; lacks "an altered bundle is not taken" "$B" "bundle/$BUN2"
  cp "$F/two.bnr" "$A/v1/bundle/$BUN2"; peer "$B" --once > "$T/o" 2>&1 || true; has "  the real one is, later" "$B" "bundle/$BUN2"

  B=$T/wrongkey; A=$T/a; newdir "$B" other; newdir "$T/third" third
  peers "$B" "http://127.0.0.1:$P6" 500 "$T/third/relay.bpub.json"
  once "a peer with another key than the pinned one" 1 "$B"; is "  log" "$(total_of "$B")" 0
  for x in http://192.0.2.1 http://example.com/ http://127.0.0.1.example.com http://localhost@192.0.2.1 ftp://127.0.0.1; do
    B=$T/plain; rm -rf "$B"; newdir "$B" other; peers "$B" "$x"; i=$SECONDS
    no "refuse $x" peer "$B" --once; if [ $((SECONDS - i)) -gt 4 ]; then bad "  it tried to connect"; fi; done
  no "refuse no mode" peer "$B"; echo '{' > "$B/peers.json"; no "refuse a broken peers file" peer "$B" --once

  B=$T/loop; newdir "$B" other; peers "$B" "http://127.0.0.1:$P6"
  "$DIST/bcanon_peer" --fs-root "$B" --key-slot "relay=file://$K/other.hex" --binaric-end --peers peers.json --allowlist allow.json --interval-secs 1 > "$T/loop.log" 2>&1 & x=$!
  echo "$x" >> "$W/pids"; for i in $(seq 100); do if [ "$(total_of "$B")" = 7 ]; then break; fi; sleep 0.1; done
  put "$A" relay msg n2.json; n="msg/$(id msg n2.json)"; for i in $(seq 100); do if [ -f "$B/v1/$n" ]; then break; fi; sleep 0.1; done
  has "--interval-secs picks up a new entry" "$B" "$n"; stop "$x"; verified "  after it" "$B"
}

# What the CLI writes as an author's answer goes in by submission and comes out by sync and by peering.
section_response() {
  A=$T/data; D=$A; PORT=$P19; newdir "$D" relay; relay "$D" relay "$PORT"
  is "verifier and CLI agree on the id of an advisory_response" "$(id msg response.json 2>&1)" "$RESPONSE"
  yes "canon submit of an advisory_response" cli --msg "$F/response.json"
  has "  stored" "$D" "msg/$RESPONSE"; is "  log" "$(total_of "$D")" 1; verified "  after it" "$D"
  again "  again" msg response.json "$RESPONSE"; again "  of exactly 64 KiB" msg max_response.json "$RESPONSE"
  yes "canon sync" timeout 60 binaric canon sync --relay "http://127.0.0.1:$PORT" --trust "$D/relay.bpub.json" --cache "$T/cache"
  yes "  it came back" python3 - "$F/response.json" "$T/cache/advisories" <<'P'
import json, pathlib, sys
want = json.load(open(sys.argv[1]))
assert any(json.loads(f.read_bytes()) == want for f in pathlib.Path(sys.argv[2]).rglob("*.bmsg.json"))
P
  B=$T/other; newdir "$B" other; peers "$B" "http://127.0.0.1:$PORT"; once "pull of an advisory_response" 0 "$B"
  has "  it came" "$B" "msg/$RESPONSE"; yes "  the same bytes" cmp "$A/v1/msg/$RESPONSE" "$B/v1/msg/$RESPONSE"; verified "  after it" "$B"
}

# A peer from before the message forms, honest but with messages that are refused now.
section_forms() {
  local x o broken note bad gets; A=$T/a; newdir "$A" relay; serve "$A" "$P20"
  old() { o=$(cd "$A" && "$W/log_any" --fs-root "$A" --key-slot "relay=file://$K/relay.hex" --binaric-end "in/$1" "$2" 2>&1) || bad "setup: log $1: $o"; }
  broken=$(cli_id form_retract.json); note=$(cli_id note.json); bad=$(cli_id n1.json)
  python3 - "$A/in/" <<'P'
import json, sys
def stored(src, out, f=lambda j: None): # compact and format first, as a relay stores it
    j = json.load(open(sys.argv[1] + src)); f(j); json.dump({"format": j.pop("format"), **j}, open(sys.argv[1] + out, "w"), separators=(",", ":"))
stored("form_retract.json", "old1"); stored("note.json", "old2")
stored("n1.json", "old3", lambda j: j.update(payload_hex="00" + j["payload_hex"][2:]))
P
  old old1 "$broken"; old old2 "$note"; old old3 "$bad"; put "$A" relay msg small.json
  B=$T/other; newdir "$B" other; peers "$B" "http://127.0.0.1:$P20"; once "pull from a relay with old messages" 0 "$B"
  yes "  a broken form is refused" grep -q "msg $broken refused: retract: severity must be" "$T/o"
  yes "  so is a kind no longer taken" grep -q "msg $note refused: unknown message kind" "$T/o"
  yes "  damage is something else" grep -q "msg $bad is served damaged" "$T/o"
  lacks "  none is taken" "$B" "msg/$broken" "msg/$note" "msg/$bad"; has "  what follows is" "$B" "msg/$(id msg small.json)"; is "  log" "$(total_of "$B")" 1
  once "pull again" 0 "$B"; once "and again" 0 "$B"
  gets() { grep -c "GET /v1/msg/$1 " "$T/serve.$P20"; }
  is "  only the damaged one is tried again" "$(gets "$broken") $(gets "$note") $(gets "$bad")" "1 1 3"
  for x in "$broken" "$note"; do is "  an old message is still served" "$(http "http://127.0.0.1:$P20/v1/msg/$x")" 200; done
  is "  nothing counts against the peer" "$(state "$B" consecutive_errors) $(state "$B" cooldown_until_unix) '$(state "$B" hard_trip_reason)'" "0 0 ''"
  verified "  after it" "$B"
}

section_breakers() {
  A=$T/a; newdir "$A" relay; put "$A" relay msg retract.json advisory.json; cp -r "$A" "$T/old"
  put "$A" relay msg n1.json; cp -r "$A" "$T/fork"; put "$A" relay msg n2.json; put "$T/fork" relay msg n3.json
  cp -r "$T/fork" "$T/fork2"; put "$T/fork2" relay msg n4.json # one ahead of A, but on the other branch
  newdir "$T/rewritten" relay; put "$T/rewritten" relay msg n5.json n6.json n7.json n8.json n9.json n10.json n11.json
  cp -r "$A" "$T/forged"; put "$T/forged" relay msg n12.json; ingest "$T/forged" relay --takedown --kind msg --id "$(id msg n12.json)" --reason "spam" > /dev/null
  sed -i 's/"reason":"spam"/"reason":"Spam"/' "$T/forged/v1/takedown/msg/"*.json
  no "the forged receipt is forged" "$V" takedown "$T/forged/v1/takedown/msg/$(id msg n12.json).json" --trust "$A/relay.bpub.json" msg "$(id msg n12.json)"
  serve "$A" "$P9"; serve "$T/old" "$P10"; serve "$T/fork" "$P11"; serve "$T/rewritten" "$P12"; serve "$T/forged" "$P13"; serve "$T/fork2" "$P14"
  local seq x now; seq=$(field "$A/v1/log/head.json" seq)
  trip() { # name, port, reason
    B=$T/b.$2; newdir "$B" other; peers "$B" "http://127.0.0.1:$P9"; once "$1: first a good pull" 0 "$B"
    local before sha; before=$(tree "$B"); sha=$(state "$B" last_verified_chunk_sha256); peers "$B" "http://127.0.0.1:$2"; now=$(date +%s); once "  then the peer changes" 1 "$B"
    if grep -q "HARD BREAKER $3" "$T/o"; then ok "  hard breaker $3"; else bad "  no hard breaker $3: $(tail -c 400 "$T/o")"; fi
    if [ "$3" != forged-takedown ]; then is "  nothing was taken" "$(tree "$B")" "$before"; fi
    is "  state" "$(state "$B" last_seq) $(state "$B" last_verified_chunk_sha256) $(state "$B" hard_trip_reason)" "$seq $sha $3"
    x=$(($(state "$B" cooldown_until_unix) - now)); if [ "$x" -ge 86400 ] && [ "$x" -le 86420 ]; then ok "  for 24 hours"; else bad "  for $x seconds"; fi
    peers "$B" "http://127.0.0.1:$P9"; once "  the good peer is skipped as well" 1 "$B"; yes "  and it says so" grep -q "in cooldown until" "$T/o"
    BEFORE="--clock-ms $(((now + 86300) * 1000))" once "  still after 23 h 58 min" 1 "$B"
    BEFORE="--clock-ms $(((now + 86430) * 1000))" once "  but not after 24 h" 0 "$B"
    is "  state" "$(state "$B" consecutive_errors) $(state "$B" cooldown_until_unix) '$(state "$B" hard_trip_reason)'" "0 0 ''"; verified "  after it" "$B"; }
  trip "rollback" "$P10" rollback
  trip "another head with the same seq" "$P11" equivocation
  trip "a next head that does not follow ours" "$P14" equivocation
  trip "a rewritten chunk" "$P12" rewritten-chunk
  trip "a forged takedown receipt" "$P13" forged-takedown
  B=$T/b.$P10; peers "$B" "http://127.0.0.1:$P10"; BEFORE="--clock-ms $(((now + 90000) * 1000))" once "rollback trips again after the cooldown" 1 "$B"

  B=$T/soft; newdir "$B" other; python3 - "$T/dead" <<'P'
import socket, sys
s = socket.socket(); s.bind(("127.0.0.1", 0)); open(sys.argv[1], "w").write(str(s.getsockname()[1]))
P
  peers "$B" "http://127.0.0.1:$(cat "$T/dead")"; now=$(date +%s)
  for x in 1 2; do once "no answer, error $x" 1 "$B"; is "  state" "$(state "$B" consecutive_errors) $(state "$B" cooldown_until_unix)" "$x 0"; done
  once "no answer, error 3" 1 "$B"; x=$(($(state "$B" cooldown_until_unix) - now))
  if [ "$(state "$B" consecutive_errors)" = 3 ] && [ "$x" -ge 60 ] && [ "$x" -le 75 ]; then ok "  soft breaker for a minute"; else bad "  soft breaker for $x s"; fi
  is "  it is not a hard one" "$(state "$B" hard_trip_reason)" ""
  once "  skipped" 1 "$B"; yes "  and it says so" grep -q "in cooldown until" "$T/o"
  BEFORE="--clock-ms $(((now + 100) * 1000))" once "  error 4" 1 "$B"; x=$(($(state "$B" cooldown_until_unix) - now - 100))
  if [ "$x" -ge 120 ] && [ "$x" -le 125 ]; then ok "  twice as long"; else bad "  error 4: $x s"; fi
  peers "$B" "http://127.0.0.1:$P9"; BEFORE="--clock-ms $(((now + 400) * 1000))" once "  back to normal" 0 "$B"
  is "  state" "$(state "$B" consecutive_errors) $(state "$B" cooldown_until_unix) $(total_of "$B")" "0 0 4"
}

# ---- the waiting room ---------------------------------------------------------------------------------------
waiting() { # data dir, key name, arguments; CLOCK: host options
  local dir=$1 key=$2; shift 2
  # shellcheck disable=SC2086
  timeout 60 "$DIST/bcanon_waiting" --fs-root "$dir" --key-slot "relay=file://$K/$key.hex" ${CLOCK:-} --binaric-end "$@"; }
from() { local ip=$1; shift; post "$@" -H "X-Forwarded-For: $ip"; } # address, kind, file
inroom() { find "$1/waiting/$2" -type f 2> /dev/null | wc -l; } # data dir, kind
waits() { # name, address, kind, file, id: a 202, and nothing in the log
  local before st; before=$(tree "$D"); st=$(from "$2" "$3" "$4")
  is "$1" "$st|$(hdr Content-Type)|$(cat "$T/b")" "202|application/json|{\"status\":\"waiting\",\"kind\":\"$3\",\"id\":\"$5\",\"error\":\"waiting for the operator of this relay\"}"
  is "  the log is untouched" "$(tree "$D")" "$before"; is "  one file" "$(find "$D/waiting/$3" -name "*-$5.json" | wc -l)" 1; }
turned() { local n=$1 want=$2 ip=$3; shift 3; refused "$n" "$want" "$@" -H "X-Forwarded-For: $ip"; } # name, status, address, kind, file
tool() { # name, exit status, data dir, arguments
  local n=$1 want=$2 dir=$3 c=0; shift 3; waiting "$dir" relay "$@" > "$T/o" 2> "$T/e" || c=$?
  if [ "$c" = "$want" ]; then ok "$n"; else bad "$n: exit $c, want $want: $(head -c 300 "$T/e")"; fi; }
empty() { rm -rf "$1/waiting"; mkdir -p "$1"/waiting/{msg,record,dropped}; }
fill() { # data dir, kind, number, size, first IPv4 network in hex or "peer": empty files, as the limits only read names
  python3 - "$@" <<'P'
import sys, time
d, kind, n, size, src = sys.argv[1:]
for i in range(int(n)):
    s = f"{i // 64 + 1:064x}" if src == "peer" else f"{int(src, 16) + i:08x}"
    open(f"{d}/waiting/{kind}/{int(time.time())}-{int(size):06d}-{s}-{i + 1:064x}.json", "w").close()
P
}
allowed() { python3 -c 'import json,sys; print(*json.load(open(sys.argv[1]))["allowed_fps"])' "$1/allow.json"; }

section_waiting() {
  local x o i before list; D=$T/data; PORT=$P21; newdir "$D" relay; relay "$D" relay "$PORT" --waiting-room --rate-limit-per-min 1000000; serve "$D" "$P22"
  tool "the list of a relay without a room" 0 "$D" list; is "  is empty" "$(cat "$T/o" "$T/e")" ""
  added "a known signer" msg small.json "$(id msg small.json)"; refused "  with a bad signature" 400 record one.badsig.pkg.json
  no "  neither makes a room" test -e "$D/waiting"
  turned "a stranger with a bad signature" 400 192.0.2.1 msg outmsg.badsig.json; turned "  a package" 400 192.0.2.1 record foreign.badsig.pkg.json
  waits "a message of a stranger" 192.0.2.1 msg outmsg.json "$OUTMSG"; waits "  again, from elsewhere" 192.0.2.9 msg outmsg.json "$OUTMSG"
  is "  the relay logs it once" "$(grep -c "^[0-9]* waiting msg $OUTMSG$" "$T/relay.$PORT")" 1
  waits "  a copy with a bad signature changes nothing" 192.0.2.9 msg outmsg.badsig.json "$OUTMSG"
  waits "a package of a stranger" 192.0.2.1 record foreign.pkg.json "$OUTREC"
  for x in "$P21" "$P22"; do
    is "  neither is served" "$(http "http://127.0.0.1:$x/v1/msg/$OUTMSG") $(http "http://127.0.0.1:$x/v1/record/$OUTREC")" "404 404"
    for o in "$D"/waiting/msg/*; do no "  nor is the room" grep -q 200 <<< "$(http "http://127.0.0.1:$x/waiting/msg/${o##*/}") $(http "http://127.0.0.1:$x/v1/../waiting/msg/${o##*/}")"; done; done
  o=$(cli --msg "$F/outmsg.json" 2>&1 || true); if grep -q "waiting for the operator" <<< "$o"; then ok "  today's CLI says what happens"; else bad "  the CLI says: ${o:0:300}"; fi
  turned "a bundle does not wait" 403 192.0.2.2 bundle foreign.bnr
  turned "nor a broken form" 422 192.0.2.2 msg form_outmsg.json; turned "nor Ed25519" 403 192.0.2.2 msg edmsg.json
  turned "nor garbage" 400 192.0.2.2 msg garbage.json; is "  the room has one of each" "$(inroom "$D" msg) $(inroom "$D" record)" "1 1"

  tool "list" 0 "$D" list; list=$(cat "$T/o"); is "  both, the message first" "$(awk '$1 == "id" { print $2 }' <<< "$list" | xargs)" "$OUTMSG $OUTREC"
  for x in "retract bug, just now, from 192.0.2.1" "  signer  $OUT_FP" "  about   $CELL" "  says    small" "package seq 1, just now, from 192.0.2.1" "  about   demo/foreign" '  says    a \"quoted\" é'; do
    yes "  has: $x" grep -qxF -- "$x" "$T/o"; done
  tool "show" 0 "$D" show "$OUTMSG"; is "  it is the message" "$("$V" object msg "$T/o" 2>&1)" "$OUTMSG"
  yes "  the CLI takes it" binaric msg verify "$T/o" --trust "$K/out.bpub.json"
  tool "show a package" 0 "$D" show "$OUTREC"; is "  it is the package" "$("$V" object record "$T/o" 2>&1)" "$OUTREC"
  nokey() { timeout 60 "$DIST/bcanon_waiting" --fs-root "$D" --allow-keystore --binaric-end "$@" 2>&1; }
  is "  none of it needs the key" "$(nokey list)|$(nokey show "$OUTREC" | cmp - "$T/o" 2>&1)" "$list|"; no "  but admit does" nokey admit "$OUTMSG"
  x=$(printf '%064d' 7); snap() { find "$D" -type f ! -name .lock | LC_ALL=C sort | xargs sha256sum; }; before=$(snap)
  for o in show admit drop; do tool "$o an id that is not there" 1 "$D" "$o" "$x"; yes "  says so" grep -q "nothing with this id is waiting" "$T/e"; done
  for o in "" "lists" "list $x" "show" "show ${x:1}" "show ../../allow.json" "admit $x --allow" "admit $x --force allow.json" "drop $x $x"; do
    # shellcheck disable=SC2086
    tool "bad arguments: '${o:0:20}'" 2 "$D" $o; yes "  usage" grep -q "usage:" "$T/e"; done
  tool "admit a package without --allow" 1 "$D" admit "$OUTREC"; yes "  says why" grep -q -- "--allow" "$T/e"
  tool "admit with an allowlist that is not there" 1 "$D" admit "$OUTREC" --allow none.json
  is "  none of this changed anything" "$(snap)" "$before"
  echo '{' > "$D/broken.json"; tool "admit with a broken allowlist" 1 "$D" admit "$OUTREC" --allow broken.json; is "  which stays" "$(cat "$D/broken.json")" '{'

  tool "admit the message" 0 "$D" admit "$OUTMSG"; has "  it is stored" "$D" "msg/$OUTMSG"; is "  and logged" "$(total_of "$D") $(inroom "$D" msg)" "2 0"; verified "  after it" "$D"
  is "  served" "$(http "http://127.0.0.1:$P22/v1/msg/$OUTMSG")" 200; again "  the sender hears of it" msg outmsg.json "$OUTMSG"
  is "  the allowlist is as before" "$(cat "$D/allow.json")" "$(cat "$W/allow.json")"; waits "  the signer's next one waits" 192.0.2.1 msg x20.json "$(id msg x20.json)"
  tool "admit the package and its author" 0 "$D" admit "$OUTREC" --allow allow.json; verified "  after it" "$D"
  is "  the author is allowed, and the others still are" "$(allowed "$D")" "$ED_FP $AUTHOR_FP $OUT_FP"
  added "  now the bundle comes in" bundle foreign.bnr "$OUTBUN"; again "  and the package is a duplicate" record foreign.pkg.json "$OUTREC"
  added "a waiting message sent again, as the signer is known now" msg x20.json "$(id msg x20.json)"
  tool "  list" 0 "$D" list; is "  it no longer waits" "$(cat "$T/o")|$(inroom "$D" msg)" "|0"
  cp "$W/allow.json" "$D/allow.json"

  x=$(id msg x1.json); waits "a message to drop" 192.0.2.1 msg x1.json "$x"; is "  drop, without the key" "$(nokey drop "$x")" "dropped $x"; is "  it is gone" "$(inroom "$D" msg)" 0
  turned "  and stays away" 403 192.0.2.1 msg x1.json; says "not accepted by this relay"
  waits "  another one may wait" 192.0.2.1 msg x2.json "$(id msg x2.json)"; o=$(date +%s)
  CLOCK="--clock-ms $(((o + 3887900) * 1000))" tool "just before 45 days" 0 "$D" list; yes "  it still waits" grep -q "44 days ago" "$T/o"
  CLOCK="--clock-ms $(((o + 3888100) * 1000))" tool "after 45 days" 0 "$D" list; is "  it does not, and the drop is forgotten" "$(cat "$T/o")|$(inroom "$D" msg) $(inroom "$D" dropped)" "|0 0"
  waits "  the one dropped may come again" 192.0.2.1 msg x1.json "$x"
  ingest "$D" relay --takedown --kind msg --id "$OUTMSG" --reason spam > /dev/null || bad "takedown"; is "one taken down does not wait" "$(from 192.0.2.3 msg outmsg.json)" 410

  # Limits by network.
  empty "$D"; for x in 1 2 3 4 5; do is "message $x of a network" "$(from "2001:db8:0:1::$x" msg "x$x.json")" 202; done
  turned "the sixth, from another address of the same /64" 429 2001:db8:0:1:ffff::1 msg x6.json; is "  no promise when to come back" "$(hdr Retry-After)" ""
  is "  one that waits already is no sixth" "$(from 2001:db8:0:1::1 msg x1.json)" 202
  is "  the next /64 is another network" "$(from 2001:db8:0:2::1 msg x6.json)" 202
  is "a security report after them" "$(from 192.0.2.1 msg xsec.json)" 202; tool "  list" 0 "$D" list; is "  it comes first" "$(head -n 1 "$T/o" | cut -d, -f1)" "retract security"
  for x in two_out six_out; do is "package $x of a network" "$(from 192.0.2.1 record "$x.pkg.json")" 202; done
  turned "  the third" 429 192.0.2.1 record third_out.pkg.json
  turned "a message over 256 KiB" 413 192.0.2.7 msg big_out.json; is "  one just below" "$(from 192.0.2.7 msg below_out.json)" 202
  turned "a package whose text changes direction" 422 192.0.2.7 record bidi.pkg.json

  # A full room.
  empty "$D"; fill "$D" record 64 1000 0a000000; turned "64 packages wait: no more" 503 192.0.2.1 record two_out.pkg.json; says "the waiting room of this relay is full; try another relay"
  is "  messages have their own space" "$(from 192.0.2.1 msg x1.json)" 202
  fill "$D" msg 255 1000 0a000000; turned "256 messages wait: no more" 503 192.0.2.2 msg x2.json; is "  one of them may ask" "$(from 192.0.2.2 msg x1.json)" 202
  added "  a known signer goes straight in" msg n3.json "$(id msg n3.json)"; is "  past the room" "$(inroom "$D" msg)" 256
  empty "$D"; fill "$D" msg 128 262144 0a000000; turned "32 MiB wait: no more" 503 192.0.2.2 msg x2.json
  empty "$D"; fill "$D" msg 128 1000 peer; for x in 1 2 3; do is "peers use all of their half, stranger $x still comes in" "$(from 192.0.2.1 msg "x$x.json")" 202; done
  empty "$D"; o=$(date +%s); for i in $(seq 1030); do : > "$D/waiting/dropped/$((o - 2000 + i))-$(printf '%064d' "$i")"; done
  : > "$D/waiting/dropped/1700000000-$(printf '%064d' 9999)"; : > "$D/waiting/msg/$o-000010-c0000201-$(id msg x1.json).json.tmp"; : > "$D/waiting/msg/README"
  is "the room cleans up" "$(from 192.0.2.1 msg x1.json) $(inroom "$D" dropped)" "202 1024"
  is "  the oldest drops go first" "$(find "$D/waiting/dropped" -type f | sort | head -n 1 | grep -o '[0-9]*$')" "$(printf '%064d' 7)"
  is "  and what was half written" "$(find "$D/waiting" -name '*.tmp' | wc -l)" 0; yes "  but not what it does not know" test -e "$D/waiting/msg/README"

  # Many at once.
  one() { curl -sS --max-time 60 -o /dev/null -w '%{http_code}\n' -H Expect: -H "X-Forwarded-For: $1" --data-binary "@$F/x$2.json" "http://127.0.0.1:$PORT/v1/submit/msg"; }
  empty "$D"; export F PORT; export -f one
  is "19 at once from one network" "$(seq 19 | xargs -P 19 -I{} bash -c 'one 192.0.2.1 {}' | sort | uniq -c | xargs) $(inroom "$D" msg)" "5 202 14 429 5"
  empty "$D"; is "one message from twenty at once" "$(seq 20 | xargs -P 20 -I{} bash -c 'one 192.0.2.{} 1' | sort | uniq -c | xargs) $(inroom "$D" msg)" "20 202 1"

  # A package that waits from before its bundle was stored with another file.
  empty "$D"; x=$(id record one_again.pkg.json); cp "$D/allow.json" "$T/allow"; printf '{"format":"binaric-canon-allowlist/1","allowed_fps":[]}' > "$D/allow.json"
  is "a second file's package waits" "$(from 192.0.2.1 record one_again.pkg.json)" 202; cp "$T/allow" "$D/allow.json"
  added "  the first file's record" record one.pkg.json "$REC"; added "  and the first file" bundle one.bnr "$BUN"
  tool "  then it is not admitted" 1 "$D" admit "$x" --allow allow.json; yes "  says why" grep -q "another file of this bundle" "$T/e"; tool "  but dropped" 0 "$D" drop "$x"
  verified "at the end" "$D"
}

section_waitpeer() {
  A=$T/a; newdir "$A" relay; put "$A" relay msg outmsg.json x1.json x2.json x3.json big_out.json retract.json; put "$A" relay record foreign.pkg.json; serve "$A" "$P23"
  local fp; B=$T/off; newdir "$B" other; peers "$B" "http://127.0.0.1:$P23"; once "without --waiting-room" 0 "$B"; no "  there is no room" test -e "$B/waiting"
  B=$T/b; newdir "$B" other; peers "$B" "http://127.0.0.1:$P23"
  pull() { local c=0; peer "$B" --once --waiting-room > "$T/o" 2>&1 || c=$?; if [ "$c" = 0 ]; then ok "$1"; else bad "$1: exit $c: $(tail -c 300 "$T/o")"; fi; }
  empty "$B"; : > "$B/waiting/dropped/$(date +%s)-$(id msg x2.json)"
  pull "with it"; is "  messages of strangers wait, packages do not" "$(inroom "$B" msg) $(inroom "$B" record) $(total_of "$B")" "3 0 1"; has "  what is known comes in" "$B" "msg/$RETRACT"
  yes "  the output says so" grep -q "msg $OUTMSG waits for the operator" "$T/o"; yes "  and what is too large" grep -q "refused: larger than 256 KiB" "$T/o"
  is "  what was dropped here stays away" "$(find "$B/waiting/msg" -name "*$(id msg x2.json)*" | wc -l)" 0
  fp=$(field "$A/relay.bpub.json" pubkey_sha256); is "  the list names the peer" "$(waiting "$B" other list | grep -c "from peer $fp")" 3
  is "  nothing is owed" "$(state "$B" consecutive_errors) $(grep -c ' 0 not served' "$T/o")" "0 1"
  rm "$B"/v1/peer-state/*.json; pull "everything again"; is "  the same three" "$(inroom "$B" msg) $(total_of "$B")" "3 1"
  yes "admit one" waiting "$B" other admit "$OUTMSG"; has "  it is in the log" "$B" "msg/$OUTMSG"; verified "  after it" "$B"
  # What one operator admits waits at the next relay.
  serve "$B" "$P24"; C=$T/c; newdir "$C" third; A=$B peers "$C" "http://127.0.0.1:$P24"; yes "the next relay pulls it" timeout 60 "$DIST/bcanon_peer" --fs-root "$C" --key-slot "relay=file://$K/third.hex" --binaric-end --peers peers.json --allowlist allow.json --once --waiting-room
  is "  there it waits" "$(find "$C/waiting/msg" -name "*$OUTMSG.json" | wc -l)" 1

  # A record for a second file of a bundle comes in from a peer, as its file may be served elsewhere.
  A2=$T/second; newdir "$A2" third; put "$A2" third record one.pkg.json one_again.pkg.json; put "$A2" third bundle one.again.bnr
  B=$T/hasone; newdir "$B" other; put "$B" other record one.pkg.json; put "$B" other bundle one.bnr
  serve "$A2" "$P27"; A=$A2 peers "$B" "http://127.0.0.1:$P27"; pull "a peer with a second file of a bundle"
  is "  its record comes in, its file does not" "$(total_of "$B") $(cmp "$F/one.bnr" "$B/v1/bundle/$BUN" && echo same)" "3 same"; verified "  after it" "$B"

  # A full room must not stop the sync.
  B=$T/full; newdir "$B" other; peers "$B" "http://127.0.0.1:$P23"; empty "$B"; fill "$B" msg 128 1000 peer; pull "peers have used up their half"
  is "  what is known still comes" "$(total_of "$B") $(inroom "$B" msg)" "1 128"; is "  the output names the others" "$(grep -c 'skipped: the waiting room has no space' "$T/o")" 4
  is "  and nothing is tried again" "$(state "$B" consecutive_errors) $(grep -c ' 0 not served' "$T/o")" "0 1"
  cp -r "$A" "$T/bad"; python3 - "$T/bad/v1/msg/$OUTMSG" <<'P'
import sys
t = open(sys.argv[1]).read(); k = t.index('"sig_hex":"') + 100
open(sys.argv[1], "w").write(t[:k] + ("0" if t[k] != "0" else "1") + t[k + 1:])
P
  serve "$T/bad" "$P25"; B=$T/forged; newdir "$B" other; peers "$B" "http://127.0.0.1:$P25"; pull "a stranger's message with a bad signature"
  yes "  is refused" grep -q "msg $OUTMSG refused: signature is not valid" "$T/o"; is "  and does not wait" "$(find "$B/waiting/msg" -name "*$OUTMSG*" | wc -l)" 0
}

# Any program killed at any point: nothing admitted is lost, and nothing is half written.
cat > "$W/kill.py" <<'P'
# Runs the program after the longest delay in ms and "--", kills it after a random part of that delay, and exits 0 if that
# was in time. With a port and a file first it is a relay that already runs, by its pid, which is sent the file.
import os, random, signal, subprocess, sys, time
a = sys.argv[1:]; most = float(a.pop(0)) / 1000
if a[0] == "--":
    p = subprocess.Popen(a[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(random.random() * most); p.kill(); sys.exit(p.wait() != -signal.SIGKILL)
import socket
pid, port, file, ip = a; body = open(file, "rb").read(); s = socket.create_connection(("127.0.0.1", int(port)))
s.sendall(f"POST /v1/submit/msg HTTP/1.1\r\nX-Forwarded-For: {ip}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
time.sleep(random.random() * most); os.kill(int(pid), signal.SIGKILL); s.settimeout(5)
try: got = s.recv(9)
except OSError: got = b""
sys.exit(got != b"")
P
section_waitkill() {
  local i x n=0 left ids=(); D=$T/data; PORT=$P26; newdir "$D" relay
  for i in $(seq 20); do ids+=("$(id msg "x$i.json")"); done
  for i in $(seq 20); do
    relay "$D" relay "$PORT" --waiting-room; if python3 "$W/kill.py" 4 "$LAST" "$PORT" "$F/x$i.json" "192.0.2.$i"; then n=$((n + 1)); fi; { wait "$LAST"; } 2> /dev/null
    for left in "$D"/waiting/msg/*.json; do if [ -e "$left" ] && ! "$V" object msg "$left" > /dev/null 2>&1; then bad "half written: $left"; fi; done; done
  if [ "$n" -gt 0 ]; then ok "the relay was killed before its answer $n times in 20, with $(inroom "$D" msg) messages in"; else bad "the relay was never killed in time"; fi
  relay "$D" relay "$PORT" --waiting-room; for i in $(seq 20); do x=$(from "192.0.2.$i" msg "x$i.json"); if [ "$x" != 202 ]; then bad "message $i after the kills: $x"; fi; done
  is "all of them wait, once each" "$(inroom "$D" msg) $(find "$D/waiting/msg" -name '*.json' | wc -l)" "20 20"
  n=0
  for i in $(seq 0 19); do
    for _ in 1 2 3; do if python3 "$W/kill.py" 5 -- "$DIST/bcanon_waiting" --fs-root "$D" --key-slot "relay=file://$K/relay.hex" --binaric-end admit "${ids[$i]}" --allow allow.json; then n=$((n + 1)); fi; done
    left=$(find "$D/waiting/msg" -name "*${ids[$i]}.json" | wc -l)
    if [ "$left" = 1 ] && ! waiting "$D" relay admit "${ids[$i]}" --allow allow.json > "$T/o" 2>&1; then bad "item $i cannot be admitted again: $(head -c 200 "$T/o")"; fi
    if [ "$(grep -c "${ids[$i]}" "$D/v1/log/000000.jsonl")" != 1 ]; then bad "item $i is not in the log once"; fi; done
  if [ "$n" -gt 0 ]; then ok "admit was killed $n times in 60"; else bad "admit was never killed in time"; fi
  is "all are in the log" "$(total_of "$D") $(inroom "$D" msg)" "20 0"; verified "after the kills" "$D"
  is "the allowlist is whole" "$(allowed "$D")" "$ED_FP $AUTHOR_FP $OUT_FP"
}

# ---- run ----------------------------------------------------------------------------------------------------
LIST=("$@"); if [ $# = 0 ]; then LIST=(submit bundle ed25519 response forms rollover rate peer breakers waiting waitpeer waitkill); fi
JOBS=()
for s in "${LIST[@]}"; do
  mkdir "$W/$s"
  ( trap - EXIT; set +e; T=$W/$s; cd "$T" || exit 1; "section_$s"; echo "END $s" ) > "$W/$s.log" 2>&1 & JOBS+=($!)
done
for j in "${JOBS[@]}"; do wait "$j" || true; done
FAIL=0; PASS=0
for s in "${LIST[@]}"; do
  echo "== $s"; grep -v '^END ' "$W/$s.log" || true
  if ! grep -q "^END $s" "$W/$s.log"; then echo "FAIL section $s did not finish"; FAIL=$((FAIL + 1)); fi
  PASS=$((PASS + $(grep -c '^PASS ' "$W/$s.log" || true))); FAIL=$((FAIL + $(grep -c '^FAIL ' "$W/$s.log" || true)))
done
echo "$PASS passed, $FAIL failed"; [ "$FAIL" = 0 ]
